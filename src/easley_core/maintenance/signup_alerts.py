"""Operator Telegram alerts for completed self-service signups.

Each run reads completed signups after a private checkpoint, sends at most one
bounded batch through an injected callable, and advances the checkpoint only
after a confirmed delivery. The source database is opened read-only and is never
modified; the checkpoint, its temporary file and the cross-process lock live in
the configured state directory. The operator entry point owns flags,
configuration and process output.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import create_engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from ..source import locks
from ..store.models import SignupSetup, Workspace
from ..store.readonly import InvalidStore, _connect, require_release_schema

DEFAULT_STATE_DIR = "/var/lib/easley-signup-alerts"
"""Default systemd StateDirectory for the checkpoint and lock files."""

CHECKPOINT_FILE = "workspace-id"
"""Name of the durable checkpoint inside the state directory."""

BATCH_LIMIT = 10
"""Most completed signups one run may deliver."""

TELEGRAM_ENDPOINT = "https://api.telegram.org/bot{token}/sendMessage"
TELEGRAM_TIMEOUT_SECONDS = 10.0
"""Bound on one Telegram request, including connect and response."""

MAX_CREDENTIAL_BYTES = 1024
"""Largest Telegram credentials file accepted."""

MAX_RESPONSE_BYTES = 32 << 10
"""Largest Telegram response body read while confirming delivery."""

_BOT_TOKEN = re.compile(r"[0-9]{1,20}:[A-Za-z0-9_-]{1,100}\Z")
_CHECKPOINT = re.compile(r"[+-]?[0-9]+\Z")
_POLL_SECONDS = 0.05


class SignupAlertError(Exception):
    """A signup alert request, checkpoint or delivery could not complete safely."""


@dataclass(frozen=True, slots=True)
class SignupAlert:
    """One completed signup that deserves an operator notification."""

    workspace_id: int
    workspace_name: str


@dataclass(frozen=True, slots=True)
class TelegramSignupAlert:
    """A validated Telegram destination for signup alerts."""

    token: str = field(repr=False)
    chat_id: int

    def send(self, client: httpx.Client, text: str, admin_url: str) -> None:
        """Send one message with an ``Open in Admin`` button.

        ``client`` is injected so callers can bound or observe the transport.
        Transport and response details are reduced to messages that never
        contain the bot token.
        """
        body = {
            "chat_id": self.chat_id,
            "text": text,
            "reply_markup": {
                "inline_keyboard": [
                    [{"text": "Open in Admin", "url": admin_url}]
                ]
            },
        }
        try:
            with client.stream(
                "POST", TELEGRAM_ENDPOINT.format(token=self.token),
                json=body, headers={"Accept-Encoding": "identity"},
                follow_redirects=False,
            ) as response:
                if response.status_code != 200:
                    raise SignupAlertError(
                        f"Telegram alert returned HTTP {response.status_code}"
                    )
                payload = bytearray()
                for chunk in response.iter_bytes(chunk_size=4096):
                    if len(payload) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise SignupAlertError("Telegram did not confirm the alert")
                    payload.extend(chunk)
                result = json.loads(payload)
        except httpx.HTTPError:
            # HTTP client errors can include the request URL, which holds the token.
            raise SignupAlertError(
                "could not reach Telegram for the alert"
            ) from None
        except (ValueError, RecursionError):
            raise SignupAlertError(
                "Telegram did not confirm the alert"
            ) from None
        if not isinstance(result, dict) or result.get("ok") is not True:
            raise SignupAlertError(
                "Telegram did not confirm the alert"
            )

    def send_signup(
        self, client: httpx.Client, base_url: str, alert: SignupAlert
    ) -> None:
        """Send one signup alert linking to the workspace's admin page."""
        base_url = require_https_base_url(base_url)
        message = "New Easley signup: " + alert.workspace_name
        admin_url = f"{base_url}/admin/workspaces/{alert.workspace_id}"
        self.send(client, message, admin_url)

    def send_test(self, client: httpx.Client, base_url: str) -> None:
        """Send the test message without reading or advancing a checkpoint."""
        base_url = require_https_base_url(base_url)
        self.send(
            client,
            "Easley signup alerts: test message.",
            base_url + "/admin",
        )


def require_https_base_url(base_url: str) -> str:
    """Return the configured origin after requiring an HTTPS admin link."""
    origin = base_url.strip()
    if not origin.startswith("https://"):
        raise SignupAlertError(
            "BASE_URL must use HTTPS for the Admin link"
        )
    return origin.rstrip("/")


def telegram_sender(
    credentials: TelegramSignupAlert,
    base_url: str,
    *,
    client: httpx.Client | None = None,
) -> Callable[[SignupAlert], None]:
    """Build the delivery callable ``check_signup_alerts`` expects.

    Pass ``client`` to reuse a bounded transport. Otherwise each delivery uses
    a fresh client with no redirects and a ten-second timeout.
    """
    base_url = require_https_base_url(base_url)

    def send(alert: SignupAlert) -> None:
        if client is not None:
            credentials.send_signup(client, base_url, alert)
            return
        with httpx.Client(
            timeout=TELEGRAM_TIMEOUT_SECONDS, follow_redirects=False
        ) as owned:
            credentials.send_signup(owned, base_url, alert)

    return send


def send_test_alert(
    credentials: TelegramSignupAlert,
    base_url: str,
    *,
    client: httpx.Client | None = None,
) -> None:
    """Send the test message through an injected or freshly bounded client."""
    base_url = require_https_base_url(base_url)
    if client is not None:
        credentials.send_test(client, base_url)
        return
    with httpx.Client(
        timeout=TELEGRAM_TIMEOUT_SECONDS, follow_redirects=False
    ) as owned:
        credentials.send_test(owned, base_url)


def parse_telegram_credentials(path: str | os.PathLike[str]) -> TelegramSignupAlert:
    """Read a private regular JSON credentials file with a bot token and chat ID.

    Unknown JSON fields are ignored. The file must be no larger than 1024 bytes
    and grant no permission to group or other users.
    """
    try:
        file = open(path, "rb")
    except OSError as exc:
        raise SignupAlertError(f"open Telegram credentials: {exc}") from exc
    with file:
        try:
            info = os.fstat(file.fileno())
        except OSError as exc:
            raise SignupAlertError(
                f"inspect Telegram credentials: {exc}"
            ) from exc
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
            raise SignupAlertError(
                "Telegram credentials must be a private regular file"
            )
        try:
            data = file.read(MAX_CREDENTIAL_BYTES + 1)
        except OSError as exc:
            raise SignupAlertError(
                f"read Telegram credentials: {exc}"
            ) from exc
    if len(data) > MAX_CREDENTIAL_BYTES:
        raise SignupAlertError(
            "Telegram credentials need a bot token and a positive numeric "
            "private chat ID"
        )
    try:
        parsed = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SignupAlertError(
            "Telegram credentials need a bot token and a positive numeric "
            "private chat ID"
        ) from None
    if not isinstance(parsed, dict):
        raise SignupAlertError(
            "Telegram credentials need a bot token and a positive numeric "
            "private chat ID"
        )
    token = parsed.get("token")
    chat_id = parsed.get("chat_id")
    if (
        not isinstance(token, str)
        or _BOT_TOKEN.fullmatch(token) is None
        or type(chat_id) is not int
        or chat_id <= 0
    ):
        raise SignupAlertError(
            "Telegram credentials need a bot token and a positive numeric "
            "private chat ID"
        )
    return TelegramSignupAlert(token=token, chat_id=chat_id)


def read_signup_alerts(
    db_path: str | os.PathLike[str], after: int, baseline: bool
) -> list[SignupAlert]:
    """Read completed signups after ``after`` from a read-only database copy.

    A baseline read returns only the latest completed signup so a first run can
    establish its position without sending historical alerts.
    """
    path = Path(db_path)
    if not path.is_file():
        raise SignupAlertError("signup alert database does not exist")
    engine = create_engine(
        "sqlite://", creator=lambda: _connect(path), poolclass=NullPool, hide_parameters=True,
    )
    try:
        with Session(engine, autoflush=False) as session:
            connection = session.connection()
            connection.exec_driver_sql("BEGIN")
            require_release_schema(connection)
            lookup = (
                select(Workspace.id, Workspace.name)
                .join(SignupSetup, SignupSetup.completed_workspace_id == Workspace.id)
                .where(SignupSetup.completed_at.is_not(None), Workspace.id > after)
                .distinct()
            )
            if baseline:
                lookup = lookup.order_by(Workspace.id.desc()).limit(1)
            else:
                lookup = lookup.order_by(Workspace.id).limit(BATCH_LIMIT)
            return [SignupAlert(workspace_id, name) for workspace_id, name in session.execute(lookup)]
    except InvalidStore as exc:
        raise SignupAlertError(str(exc)) from exc
    except SQLAlchemyError as exc:
        raise SignupAlertError("could not read signup alert batch") from exc
    finally:
        engine.dispose()


def check_signup_alerts(
    db_path: str | os.PathLike[str],
    state_dir: str | os.PathLike[str],
    send: Callable[[SignupAlert], None],
    *,
    spacing: float = 1.0,
    timeout: float | None = None,
    cancel: Any = None,
) -> None:
    """Deliver pending signup alerts and advance the private checkpoint.

    On the first run the latest completed signup becomes the baseline and no
    alert is sent. Later runs deliver up to :data:`BATCH_LIMIT` alerts in
    workspace-ID order, pausing ``spacing`` seconds between messages. A delivery
    failure stops the run without advancing past the failed alert.
    """
    if not str(state_dir).strip():
        raise SignupAlertError("signup alert state directory is required")
    state = Path(state_dir)
    try:
        held = locks.Manager(state).acquire(
            "signup-alerts", timeout=timeout, cancel=cancel
        )
    except locks.LockError as exc:
        raise SignupAlertError(str(exc)) from exc
    with held:
        checkpoint = state / CHECKPOINT_FILE
        try:
            data = checkpoint.read_text(encoding="utf-8")
        except FileNotFoundError:
            first_run = True
            after = 0
        except OSError as exc:
            raise SignupAlertError(
                f"read signup alert checkpoint: {exc}"
            ) from exc
        else:
            first_run = False
            text = data.strip()
            if _CHECKPOINT.fullmatch(text) is None:
                raise SignupAlertError("invalid signup alert checkpoint")
            after = int(text)
            if after < 0:
                raise SignupAlertError("invalid signup alert checkpoint")

        alerts = read_signup_alerts(db_path, after, first_run)
        if first_run:
            if alerts:
                after = alerts[0].workspace_id
            save_signup_alert_checkpoint(state, after)
            return
        for index, alert in enumerate(alerts):
            if index:
                _pause(spacing, cancel)
            _check_cancelled(cancel)
            send(alert)
            save_signup_alert_checkpoint(state, alert.workspace_id)


def save_signup_alert_checkpoint(
    state_dir: str | os.PathLike[str], through: int
) -> None:
    """Atomically store the highest delivered workspace ID in the state directory."""
    if through < 0:
        raise SignupAlertError("invalid signup alert checkpoint")
    directory = Path(state_dir)
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise SignupAlertError(
            f"create signup alert state directory: {exc}"
        ) from exc
    descriptor, temporary = tempfile.mkstemp(
        prefix=".signup-checkpoint-", dir=directory
    )
    try:
        try:
            os.fchmod(descriptor, 0o600)
        except OSError as exc:
            raise SignupAlertError(
                f"create signup alert checkpoint: {exc}"
            ) from exc
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = -1
            try:
                handle.write(f"{through}\n")
                handle.flush()
                os.fsync(handle.fileno())
            except OSError as exc:
                raise SignupAlertError(
                    f"write signup alert checkpoint: {exc}"
                ) from exc
        try:
            os.replace(temporary, directory / CHECKPOINT_FILE)
        except OSError as exc:
            raise SignupAlertError(
                f"save signup alert checkpoint: {exc}"
            ) from exc
        try:
            parent = os.open(
                directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            )
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        except OSError as exc:
            raise SignupAlertError(
                f"sync signup alert state directory: {exc}"
            ) from exc
    finally:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _pause(seconds: float, cancel: Any) -> None:
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        _check_cancelled(cancel)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(_POLL_SECONDS, remaining))


def _check_cancelled(cancel: Any) -> None:
    if cancel is None:
        return
    checker = getattr(cancel, "is_set", None)
    cancelled = bool(checker()) if checker is not None else bool(cancel)
    if cancelled:
        raise SignupAlertError("signup alert run cancelled")


__all__ = [
    "BATCH_LIMIT",
    "CHECKPOINT_FILE",
    "DEFAULT_STATE_DIR",
    "SignupAlert",
    "SignupAlertError",
    "TelegramSignupAlert",
    "check_signup_alerts",
    "parse_telegram_credentials",
    "read_signup_alerts",
    "require_https_base_url",
    "save_signup_alert_checkpoint",
    "send_test_alert",
    "telegram_sender",
]
