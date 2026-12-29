"""Resumable deployment, lifecycle actions and restore.

Save request identities before sending mutations so a lost reply can be
resolved by replaying the same request.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, TextIO

from . import api, inventory
from .errors import (
    InventoryError,
    LoginRequired,
    OperationFailure,
    ServingVersionMismatch,
    SourceChanged,
    ValidationFailure,
    WaitTimeout,
)
from .jsonio import dumps_json, format_time, parse_time, utcnow
from .privatefile import lock, read_private, write_private
from .transport import TransportError
from .types import (
    App,
    Cancel,
    Capabilities,
    Inspection,
    Operation,
    PublishResult,
)

STATE_VERSION = 1
ACTION_VERSION = 1


@dataclass
class UploadIntent:
    request_id: str
    expected_revision: int
    upload_id: str = ""

    @classmethod
    def from_mapping(cls, value: dict) -> "UploadIntent":
        return cls(
            request_id=str(value.get("request_id") or ""),
            expected_revision=int(value.get("expected_revision") or 0),
            upload_id=str(value.get("upload_id") or ""),
        )

    def to_mapping(self) -> dict:
        out = {
            "request_id": self.request_id,
            "expected_revision": self.expected_revision,
        }
        if self.upload_id:
            out["upload_id"] = self.upload_id
        return out


@dataclass
class State:
    version: int = 0
    server: str = ""
    context: str = ""
    root: str = ""
    app_id: str = ""
    app_name: str = ""
    phase: str = ""
    create_request_id: str = ""
    create_request_at: datetime = field(
        default_factory=lambda: datetime(1, 1, 1, tzinfo=UTC)
    )
    begin_request_id: str = ""
    begin_request_at: datetime = field(
        default_factory=lambda: datetime(1, 1, 1, tzinfo=UTC)
    )
    base_version: int = 0
    expected_base_version: int = 0
    submission_id: str = ""
    submission_revision: int = 0
    inventory_hash: str = ""
    files: list[inventory.Entry] = field(default_factory=list)
    uploads: dict[str, UploadIntent] = field(default_factory=dict)
    publish_request_id: str = ""
    publish_request_at: datetime = field(
        default_factory=lambda: datetime(1, 1, 1, tzinfo=UTC)
    )
    publish_expected_revision: int = 0
    deployment_requested: bool = False
    published_version: int = 0
    operation_id: int = 0
    updated_at: datetime = field(default_factory=lambda: datetime(1, 1, 1, tzinfo=UTC))

    @classmethod
    def from_mapping(cls, value: dict) -> "State":
        root = str(value.get("root") or "")
        return cls(
            version=int(value.get("version") or 0),
            server=str(value.get("server") or ""),
            context=str(value.get("context") or ""),
            root=root,
            app_id=str(value.get("app_id") or ""),
            app_name=str(value.get("app_name") or ""),
            phase=str(value.get("phase") or ""),
            create_request_id=str(value.get("create_request_id") or ""),
            create_request_at=parse_time(value.get("create_request_at")),
            begin_request_id=str(value.get("begin_request_id") or ""),
            begin_request_at=parse_time(value.get("begin_request_at")),
            base_version=int(value.get("base_version") or 0),
            expected_base_version=int(value.get("expected_base_version") or 0),
            submission_id=str(value.get("submission_id") or ""),
            submission_revision=int(value.get("submission_revision") or 0),
            inventory_hash=str(value.get("inventory_digest") or ""),
            files=[
                inventory.Entry.from_mapping(item, root)
                for item in value.get("files") or []
            ],
            uploads={
                name: UploadIntent.from_mapping(intent or {})
                for name, intent in (value.get("upload_intents") or {}).items()
            },
            publish_request_id=str(value.get("publish_request_id") or ""),
            publish_request_at=parse_time(value.get("publish_request_at")),
            publish_expected_revision=int(value.get("publish_expected_revision") or 0),
            deployment_requested=bool(value.get("deployment_requested")),
            published_version=int(value.get("published_version") or 0),
            operation_id=int(value.get("operation_id") or 0),
            updated_at=parse_time(value.get("updated_at")),
        )

    def to_mapping(self) -> dict:
        out: dict[str, Any] = {
            "version": self.version,
            "server": self.server,
            "context": self.context,
            "root": self.root,
        }
        for key, value in (
            ("app_id", self.app_id),
            ("app_name", self.app_name),
        ):
            if value:
                out[key] = value
        out["phase"] = self.phase
        if self.create_request_id:
            out["create_request_id"] = self.create_request_id
        out["create_request_at"] = format_time(self.create_request_at)
        if self.begin_request_id:
            out["begin_request_id"] = self.begin_request_id
        out["begin_request_at"] = format_time(self.begin_request_at)
        out["base_version"] = self.base_version
        for key, value in (
            ("expected_base_version", self.expected_base_version),
            ("submission_id", self.submission_id),
            ("submission_revision", self.submission_revision),
            ("inventory_digest", self.inventory_hash),
        ):
            if value:
                out[key] = value
        if self.files:
            out["files"] = [entry.to_mapping() for entry in self.files]
        if self.uploads:
            out["upload_intents"] = {
                name: self.uploads[name].to_mapping() for name in sorted(self.uploads)
            }
        if self.publish_request_id:
            out["publish_request_id"] = self.publish_request_id
        out["publish_request_at"] = format_time(self.publish_request_at)
        for key, value in (
            ("publish_expected_revision", self.publish_expected_revision),
            ("deployment_requested", self.deployment_requested),
            ("published_version", self.published_version),
            ("operation_id", self.operation_id),
        ):
            if value:
                out[key] = value
        out["updated_at"] = format_time(self.updated_at)
        return out

    def unfinished(self) -> bool:
        return bool(self.phase)


def state_key(server: str, context: str, root: str) -> str:
    value = f"{server}\x00{context}\x00{root}".encode()
    return hashlib.sha256(value).hexdigest()[:24] + ".json"


class StateStore:
    def __init__(self, directory: Path):
        self.directory = directory

    def path(self, server: str, context: str, root: str) -> Path:
        return self.directory / "resume" / state_key(server, context, root)

    def load(self, server: str, context: str, root: str) -> State:
        path = self.path(server, context, root)
        try:
            data = read_private(path)
        except FileNotFoundError:
            raise
        try:
            value = json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"parse resume state: {exc}") from exc
        state = State.from_mapping(value)
        if state.version != STATE_VERSION:
            raise ValueError(f"resume state version {state.version} is not supported")
        if state.server != server or state.context != context or state.root != root:
            raise ValueError(
                "resume state belongs to a different server, context or project"
            )
        return state

    def save(self, state: State) -> None:
        if state.version == 0:
            state.version = STATE_VERSION
        state.updated_at = utcnow()
        write_private(
            self.path(state.server, state.context, state.root),
            dumps_json(state.to_mapping()),
        )

    def remove(self, state: State) -> None:
        try:
            self.path(state.server, state.context, state.root).unlink()
        except FileNotFoundError:
            pass


@dataclass
class ActionIntent:
    version: int = 0
    server: str = ""
    context: str = ""
    app_id: str = ""
    action: str = ""
    expected_revision: int = 0
    target_version: int = 0
    base_version: int = 0
    request_id: str = ""
    request_created_at: datetime = field(
        default_factory=lambda: datetime(1, 1, 1, tzinfo=UTC)
    )

    @classmethod
    def from_mapping(cls, value: dict) -> "ActionIntent":
        return cls(
            version=int(value.get("version") or 0),
            server=str(value.get("server") or ""),
            context=str(value.get("context") or ""),
            app_id=str(value.get("app_id") or ""),
            action=str(value.get("action") or ""),
            expected_revision=int(value.get("expected_revision") or 0),
            target_version=int(value.get("target_version") or 0),
            base_version=int(value.get("base_version") or 0),
            request_id=str(value.get("request_id") or ""),
            request_created_at=parse_time(value.get("request_created_at")),
        )

    def to_mapping(self) -> dict:
        out: dict[str, Any] = {
            "version": self.version,
            "server": self.server,
            "context": self.context,
            "app_id": self.app_id,
            "action": self.action,
        }
        for key, value in (
            ("expected_revision", self.expected_revision),
            ("target_version", self.target_version),
            ("base_version", self.base_version),
        ):
            if value:
                out[key] = value
        out["request_id"] = self.request_id
        out["request_created_at"] = format_time(self.request_created_at)
        return out


def action_key(server: str, context: str, app_id: str, action: str) -> str:
    value = f"{server}\x00{context}\x00{app_id}\x00{action}".encode()
    return hashlib.sha256(value).hexdigest()[:24] + ".json"


class ActionStore:
    def __init__(self, directory: Path):
        self.directory = directory

    def path(self, server: str, context: str, app_id: str, action: str) -> Path:
        return self.directory / "actions" / action_key(server, context, app_id, action)

    def load(
        self, server: str, context: str, app_id: str, action: str
    ) -> ActionIntent | None:
        try:
            data = read_private(self.path(server, context, app_id, action))
        except FileNotFoundError:
            return None
        try:
            value = json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"parse pending action: {exc}") from exc
        intent = ActionIntent.from_mapping(value)
        if (
            intent.version != ACTION_VERSION
            or intent.server != server
            or intent.context != context
            or intent.app_id != app_id
            or intent.action != action
        ):
            raise ValueError("pending action belongs to a different request")
        return intent

    def _write(self, path: Path, intent: ActionIntent) -> None:
        intent.version = ACTION_VERSION
        write_private(path, dumps_json(intent.to_mapping()))

    def save(self, intent: ActionIntent) -> None:
        path = self.path(
            intent.server,
            intent.context,
            intent.app_id,
            intent.action,
        )
        with lock(path):
            self._write(path, intent)

    def save_if_absent(self, candidate: ActionIntent) -> tuple[ActionIntent, bool]:
        """Persist one intent only when no matching action intent exists."""
        path = self.path(
            candidate.server,
            candidate.context,
            candidate.app_id,
            candidate.action,
        )
        with lock(path):
            existing = self.load(
                candidate.server,
                candidate.context,
                candidate.app_id,
                candidate.action,
            )
            if existing is not None:
                return existing, False
            self._write(path, candidate)
            return candidate, True

    def remove(self, intent: ActionIntent) -> bool:
        """Remove only the persisted intent that matches this exact request."""
        path = self.path(
            intent.server,
            intent.context,
            intent.app_id,
            intent.action,
        )
        with lock(path):
            try:
                data = read_private(path)
            except FileNotFoundError:
                return False
            try:
                current = ActionIntent.from_mapping(json.loads(data))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                return False
            if current.to_mapping() != intent.to_mapping():
                return False
            try:
                path.unlink()
            except FileNotFoundError:
                return False
            return True


@dataclass
class Result:
    app: App | None = None
    inventory: inventory.Result | None = None
    version: int = 0
    submission_id: str = ""
    operation: Operation | None = None
    wait_timed_out: bool = False
    check: dict | None = None
    unverified: bool = False
    app_id: str = ""


@dataclass
class Request:
    app_id: str = ""
    new_name: str = ""
    expected_base_version: int = 0
    wait: bool = False
    dry_run: bool = False
    resume: bool = False
    timeout: float | None = None


@dataclass
class ActionRequest:
    app_id: str
    action: str
    expected_revision: int | None = None
    wait: bool = False
    timeout: float | None = None
    yes: bool = False


@dataclass
class RestoreRequest:
    app_id: str
    version: int


@dataclass
class RestoreOutcome:
    app: App | None = None
    app_id: str = ""
    version: int = 0
    restored_from_version: int = 0
    submission_id: str = ""
    deployment_requested: bool = False
    operation: Operation | None = None
    check: dict | None = None
    unverified: bool = False


def serving_version(app: App | None) -> int:
    """Return the verified serving version, or zero when none is verified."""
    if app is None or app.availability != "running":
        return 0
    return app.active_version if app.active_version > 0 else 0


def scan_inventory(root: str) -> inventory.Result:
    """Scan a local project and map filesystem failures to source validation."""
    try:
        return inventory.scan(root)
    except InventoryError:
        raise
    except (OSError, ValueError) as error:
        raise InventoryError("validation_failed", "", str(error)) from error


def require_dockerfile(result: inventory.Result) -> None:
    """Require an editable root Dockerfile as a local source-validation check."""
    try:
        inventory.require_dockerfile(result)
    except InventoryError:
        raise
    except ValueError as error:
        raise InventoryError("validation_failed", "", str(error)) from error


def _check_error_code(error: BaseException | None) -> str:
    if error is None:
        return ""
    if isinstance(error, WaitTimeout | TimeoutError):
        return "wait_timeout"
    if isinstance(error, LoginRequired):
        return "login_required"
    if isinstance(error, TransportError):
        return "transport_error"
    if isinstance(error, api.ApiError):
        return error.code or f"http_{error.status}"
    if isinstance(error, ValueError):
        return "invalid_response"
    return "unverified"


def release_check(
    app_id: str,
    app: App | None,
    expected_version: int = 0,
    *,
    error: BaseException | None = None,
) -> dict:
    """Build stable release-check evidence from one fresh app observation."""
    serving = serving_version(app) if app is not None else None
    matched = bool(serving and (not expected_version or serving == expected_version))
    if app is None:
        reason = "unverified"
    elif app.availability != "running":
        reason = "not_running"
    elif not serving:
        reason = "no_active_release"
    elif not matched:
        reason = "version_mismatch"
    else:
        reason = "matched" if expected_version else "serving"
    out: dict[str, Any] = {
        "app_id": app_id,
        "fresh": app is not None,
        "availability": app.availability if app is not None else None,
        "active_version": app.active_version if app is not None else None,
        "source_version": app.source_version if app is not None else None,
        "status": app.status if app is not None else None,
        "desired": app.desired if app is not None else None,
        "serving_version": serving,
        "release_verified": bool(serving),
        "verified": matched,
        "reason": reason,
    }
    if expected_version > 0:
        out["expected_version"] = expected_version
    if app is None and error is not None:
        out["error_code"] = _check_error_code(error)
    return out


def mark_unverified(
    result: Result | RestoreOutcome,
    app_id: str,
    error: BaseException,
    expected_version: int = 0,
) -> None:
    result.app = None
    result.unverified = True
    result.check = release_check(app_id, None, expected_version, error=error)


def generate_identity(
    now: Callable[[], datetime] | None, kind: str
) -> tuple[str, datetime]:
    clock = now or utcnow
    return "cli_" + kind + "_" + secrets.token_hex(16), clock().astimezone(UTC)


def stable_id(*parts: str) -> str:
    hasher = hashlib.sha256()
    for part in parts:
        hasher.update(part.encode() + b"\x00")
    return "cli_" + hasher.hexdigest()[:40]


def operation_error(operation: Operation | None) -> OperationFailure:
    if operation is None:
        return OperationFailure(0, "failed")
    return OperationFailure(operation.id, operation.state, operation.detail)


class Deployer:
    def __init__(
        self,
        *,
        api_client: api.Client | None = None,
        config_dir: Path | None = None,
        context: str = "",
        root: str = ".",
        progress: TextIO | None = None,
        now: Callable[[], datetime] = utcnow,
        poll_interval: float = 2.0,
        timeout: float | None = None,
    ):
        self.api = api_client
        self.config_dir = config_dir or Path(".")
        self.context = context
        self.root = root
        self.progress = progress
        self.now = now
        self.poll_interval = poll_interval
        self.timeout = timeout
        self.caps: Capabilities | None = None

    def progressf(self, message: str) -> None:
        if self.progress is not None:
            self.progress.write(message + "\n")
            self.progress.flush()

    def chunk_size(self) -> int:
        if self.caps is None:
            raise ValueError("server capabilities are not loaded")
        size = self.caps.limit("max_upload_chunk_bytes")
        if size <= 0:
            raise ValueError("this installation accepts no fresh upload chunks")
        return size

    def poll_seconds(self) -> float:
        return self.poll_interval if self.poll_interval > 0 else 2.0

    def new_id(self, kind: str) -> tuple[str, datetime]:
        return generate_identity(self.now, kind)

    def deploy(self, request: Request) -> Result:
        return self.run(request)

    def resume(self, request: Request) -> Result:
        return self.run(request)

    def run(self, request: Request) -> Result:
        root = os.path.abspath(self.root or ".")
        if request.app_id and request.new_name:
            raise ValueError("use either --app or --new, not both")
        if (
            not request.new_name
            and not request.app_id
            and not request.dry_run
            and not request.resume
        ):
            raise ValueError("deploy requires --app APP_ID or --new NAME")
        if request.dry_run:
            try:
                found = scan_inventory(root)
            except InventoryError as error:
                raise _with_result(error, Result(inventory=inventory.Result(root=root))) from None
            try:
                self._check_local_limits_only(request, found)
            except Exception as error:  # noqa: BLE001 - inventory still prints
                raise _with_result(error, Result(inventory=found)) from None
            return Result(inventory=found)
        if self.api is None:
            raise ValueError("deploy: API client is required")

        server = self.api.base_url()
        store = StateStore(self.config_dir)
        has_state = True
        try:
            state = store.load(server, self.context, root)
        except FileNotFoundError:
            has_state = False
            state = State()
        if not has_state:
            if request.resume:
                raise ValueError(
                    "nothing to resume for this project; run easley-cli"
                    " deploy --app APP_ID"
                )
            state = self._new_state(request, root, server, store)
        else:
            if (
                request.new_name
                and state.app_name
                and request.new_name != state.app_name
            ):
                raise ValueError(
                    f'unfinished deployment for app "{state.app_name}";'
                    " run easley-cli resume or cancel it first"
                )
            if request.app_id and state.app_id and request.app_id != state.app_id:
                raise ValueError(
                    f"unfinished deployment for app {state.app_id};"
                    " run easley-cli resume or cancel it first"
                )
            self.progressf(f"Resuming unfinished deployment for app {state.app_id}")

        caps = self.api.capabilities()
        if caps.api_version != api.API_VERSION:
            raise ValueError(
                f'server reports API version "{caps.api_version}"; this client'
                f' supports "{api.API_VERSION}"'
            )
        if caps.limit("max_upload_chunk_bytes") <= 0:
            raise ValueError("this installation accepts no fresh upload chunks")
        if not caps.source.get("required") or not caps.source.get("dockerfile"):
            raise ValueError(
                "this server does not advertise the project Dockerfile source"
                " contract"
            )
        self.caps = caps

        app = None
        different_base = (
            request.expected_base_version > 0
            and request.expected_base_version != state.expected_base_version
        )
        if (
            request.app_id
            and state.app_id == request.app_id
            and not request.resume
            and state.submission_id
            and state.phase != "published"
        ):
            app = self._ensure_app(state, store)
            needs_new_base = different_base or app.source_version != state.base_version
            if (needs_new_base or state.publish_request_id) and self._is_cancelled_submission(state):
                self.progressf("The previous submission was cancelled; starting a new deployment")
                state = self._new_state(request, root, server, store, app=app)
                different_base = False
        if different_base:
            raise SourceChanged(
                "local source changed since this deployment began:"
                " a different deployment is pending; resume or cancel it first"
            )
        if app is None:
            app = self._ensure_app(state, store)
        if state.phase == "published" and (
            state.published_version == state.base_version + 1
            and state.operation_id >= 0
            and state.deployment_requested == (state.operation_id > 0)
        ):
            result = self._finish_published(state, store, request)
            if (
                request.resume
                or state.expected_base_version > 0
                or result is None
                or result.operation is None
                or not result.operation.successful()
            ):
                return result
            if (
                result.app is not None
                and result.app.source_version != state.published_version
            ):
                return result
            self.progressf(
                "The previous deployment is terminal; starting a new"
                " deployment for the current source"
            )
            following = Request(
                app_id=state.app_id,
                expected_base_version=0,
                wait=request.wait,
                dry_run=False,
                resume=False,
                timeout=request.timeout,
            )
            return self.run(following)
        if state.phase == "published" and not (state.publish_request_id and state.submission_id):
            raise ValueError("saved publish is missing acceptance evidence and cannot be replayed")
        if state.publish_request_id:
            resolved = self._resolve_publish(state, store)
            if resolved:
                return self._finish_published(state, store, request)
        self._check_base_version(app, state.expected_base_version)
        if app.source_version != state.base_version and state.submission_id:
            raise SourceChanged(
                f"app source is now version {app.source_version} but this"
                f" deployment started at {state.base_version}; cancel it and"
                " run deploy again"
            )

        if not state.submission_id:
            allow_changes = not state.files
            found = self._scan_and_limit(state, allow_changes)
            if state.base_version != app.source_version:
                if state.begin_request_id or state.submission_id:
                    raise SourceChanged(
                        f"app source is now version {app.source_version} but"
                        f" this deployment froze base version"
                        f" {state.base_version}; replay the original request or"
                        " resolve the concurrent update explicitly"
                    )
                state.base_version = app.source_version
            state.files = found.entries
            state.inventory_hash = found.inventory_digest
            if not state.begin_request_id:
                request_id, created = self.new_id("begin")
                state.begin_request_id = request_id
                state.begin_request_at = created
                store.save(state)
            submission = self._retry(
                lambda: self.api.begin_submission(
                    state.app_id,
                    "full",
                    state.base_version,
                    state.begin_request_id,
                    format_time(state.begin_request_at),
                )
            )
            if submission.app_id and submission.app_id != state.app_id:
                raise ValueError("submission belongs to a different app")
            if submission.base_version != state.base_version:
                raise SourceChanged(
                    f"server began submission at base version"
                    f" {submission.base_version}, expected {state.base_version}"
                )
            state.submission_id = submission.submission_id
            state.submission_revision = submission.submission_revision
            state.phase = "begun"
            store.save(state)

        try:
            inspection = self._inspect_submission(state.submission_id)
        except Exception as error:  # noqa: BLE001 - expired submissions reset
            if is_expired(error):
                return self._reset_expired(state, store, app, request)
            raise ValueError(f"inspect submission: {error}") from error
        if inspection.app_id and inspection.app_id != state.app_id:
            raise ValueError("submission belongs to a different app")
        if inspection.base_version != state.base_version:
            raise SourceChanged(
                f"submission base version is {inspection.base_version} but this"
                f" deployment started at {state.base_version}"
            )
        if inspection.state in {"cancelled", "expired"}:
            return self._reset_expired(state, store, app, request)
        if inspection.submission_revision > state.submission_revision:
            state.submission_revision = inspection.submission_revision
        store.save(state)

        self._scan_and_limit(state, False)
        inspection = self._upload(state, store, inspection)
        validation = self.api.validate_submission(
            state.submission_id, inspection.submission_revision
        )
        if validation.submission_revision > state.submission_revision:
            state.submission_revision = validation.submission_revision
            store.save(state)
        if not validation.success:
            raise ValidationFailure(validation.issues)
        if not validation.complete:
            raise ValueError(
                "source validation did not complete; rerun easley-cli deploy"
            )
        return self._publish(state, store, request)

    def _is_cancelled_submission(self, state: State) -> bool:
        try:
            inspection = self.api.inspect_submission(state.submission_id)
        except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired):
            return False
        return (
            inspection.state == "cancelled"
            and inspection.submission_id == state.submission_id
            and inspection.app_id == state.app_id
        )

    def _new_state(
        self, request: Request, root: str, server: str, store: StateStore,
        *, app: App | None = None,
    ) -> State:
        if request.app_id:
            if app is None:
                app = self.api.get_app(request.app_id)
            self._check_base_version(app, request.expected_base_version)
            state = State(
                version=STATE_VERSION,
                server=server,
                context=self.context,
                root=root,
                app_id=app.app_id,
                app_name=app.name,
                phase="created",
                base_version=app.source_version,
                expected_base_version=request.expected_base_version,
            )
            store.save(state)
            return state
        request_id, created = self.new_id("create")
        state = State(
            version=STATE_VERSION,
            server=server,
            context=self.context,
            root=root,
            app_name=request.new_name,
            phase="create",
            create_request_id=request_id,
            create_request_at=created,
        )
        store.save(state)
        return state

    @staticmethod
    def _check_base_version(app: App, expected: int) -> None:
        if expected > 0 and app.source_version != expected:
            raise SourceChanged(
                f"prepared update expects app source version {expected};"
                f" current version is {app.source_version}"
            )

    def _ensure_app(self, state: State, store: StateStore) -> App:
        if not state.app_id:
            return self._create(state, store)
        app = self.api.get_app(state.app_id)
        if state.app_name and app.name != state.app_name:
            raise ValueError(
                f'app {state.app_id} is now named "{app.name}", not'
                f' "{state.app_name}"; refusing to continue'
            )
        if (
            state.base_version == 0
            and state.phase == "created"
            and not state.begin_request_id
            and not state.submission_id
        ):
            state.base_version = app.source_version
        return app

    def _create(self, state: State, store: StateStore) -> App:
        app = self._retry(
            lambda: self.api.create_app(
                state.app_name,
                state.create_request_id,
                format_time(state.create_request_at),
            )
        )
        if app.name != state.app_name:
            raise ValueError(
                f'create app: server returned "{app.name}", expected'
                f' "{state.app_name}"'
            )
        state.app_id = app.app_id
        state.app_name = app.name
        state.base_version = app.source_version
        state.phase = "created"
        store.save(state)
        self.progressf(f"Created app {app.app_id} ({app.name})")
        return app

    def _scan_and_limit(self, state: State, allow_changes: bool) -> inventory.Result:
        found = scan_inventory(state.root)
        if not allow_changes and state.files:
            difference = inventory.diff(state.files, found.entries)
            if difference:
                raise SourceChanged(
                    f"local source changed since this deployment began:"
                    f" {difference}; cancel the unfinished submission"
                    f" (easley-cli cancel --submission {state.submission_id}"
                    " --yes) and run deploy again"
                )
        require_dockerfile(found)
        limits = self._project_limits()
        inventory.validate_limits(found, limits)
        return found

    def _project_limits(self) -> inventory.Limits:
        if self.caps is None:
            raise ValueError("server capabilities are not loaded")
        return inventory.Limits(
            max_files=self.caps.limit("max_files"),
            max_file_bytes=self.caps.limit("max_file_bytes"),
            max_total_bytes=self.caps.limit("max_total_bytes"),
        )

    def _check_local_limits_only(
        self, request: Request, found: inventory.Result
    ) -> None:
        require_dockerfile(found)
        if self.api is None:
            return
        try:
            caps = self.api.capabilities()
        except LoginRequired:
            return
        self.caps = caps
        inventory.validate_limits(found, self._project_limits())

    def _inspect_submission(self, submission_id: str) -> Inspection:
        merged = Inspection()
        cursor = ""
        for page in range(100):
            current = self.api.inspect_submission_section(
                submission_id, section="files", cursor=cursor, limit=100
            )
            if page == 0:
                merged = current
            else:
                merged.files.extend(current.files)
                merged.items_total = current.items_total
                merged.complete = current.complete
                merged.submission_revision = current.submission_revision
                merged.state = current.state
            if not current.next_cursor:
                break
            cursor = current.next_cursor
            if page == 99:
                raise ValueError("submission file inspection returned too many pages")
        merged.next_cursor = ""
        merged.limit_hit = False
        merged.uploads = []
        cursor = ""
        for page in range(100):
            current = self.api.inspect_submission_section(
                submission_id, section="uploads", cursor=cursor, limit=100
            )
            merged.uploads.extend(current.uploads)
            merged.submission_revision = current.submission_revision
            merged.state = current.state
            if not current.next_cursor:
                return merged
            cursor = current.next_cursor
        raise ValueError("submission upload inspection returned too many pages")

    def _upload(
        self, state: State, store: StateStore, inspection: Inspection
    ) -> Inspection:
        state.uploads = state.uploads or {}
        completed = {str(item.get("path") or ""): item for item in inspection.files}
        uploads = {str(item.get("path") or ""): item for item in inspection.uploads}
        revision = inspection.submission_revision
        if state.submission_revision > revision:
            revision = state.submission_revision
        for entry in state.files:
            entry.local = os.path.join(state.root, entry.path)
            completed_entry = completed.get(entry.path)
            if completed_entry is not None:
                if (
                    int(completed_entry.get("size") or -1) == entry.size
                    and str(completed_entry.get("sha256") or "") == entry.sha256
                ):
                    state.uploads.pop(entry.path, None)
                    store.save(state)
                    continue
                raise SourceChanged(
                    f"the server already staged a different version of" f" {entry.path}"
                )
            verify_local(entry)
            upload = uploads.get(entry.path)
            if upload is None:
                intent = state.uploads.get(entry.path)
                if intent is None:
                    intent = UploadIntent(
                        request_id=stable_id(
                            "open",
                            state.submission_id,
                            entry.path,
                            entry.sha256,
                        ),
                        expected_revision=revision,
                    )
                    state.uploads[entry.path] = intent
                    store.save(state)
                try:
                    opened = self._retry(
                        lambda intent=intent, entry=entry: self.api.open_upload(
                            state.submission_id,
                            entry.path,
                            entry.size,
                            entry.sha256,
                            intent.expected_revision,
                            intent.request_id,
                        )
                    )
                except Exception as error:  # noqa: BLE001 - classified below
                    recovered = False
                    if is_transport(error) or api.error_code(error) in {
                        "upload_offset_conflict",
                        "version_conflict",
                    }:
                        latest = self._inspect_submission(state.submission_id)
                        revision = latest.submission_revision
                        for item in latest.files:
                            if str(item.get("path") or "") == entry.path:
                                if (
                                    int(item.get("size") or -1) != entry.size
                                    or str(item.get("sha256") or "") != entry.sha256
                                ):
                                    raise SourceChanged(
                                        "the server already staged different"
                                        f" bytes for {entry.path}"
                                    ) from error
                                state.uploads.pop(entry.path, None)
                                store.save(state)
                                recovered = True
                                break
                        if recovered:
                            continue
                        for item in latest.uploads:
                            if str(item.get("path") or "") == entry.path:
                                upload = item
                                recovered = True
                                break
                    if not recovered:
                        raise ValueError(
                            f"open upload for {entry.path}: {error}"
                            " (run easley-cli resume to continue)"
                        ) from error
                else:
                    if opened.path and opened.path != entry.path:
                        raise ValueError("server opened an upload for a different path")
                    if opened.submission_revision > revision:
                        revision = opened.submission_revision
                    intent.upload_id = opened.upload_id
                    state.uploads[entry.path] = intent
                    store.save(state)
                    upload = {
                        "upload_id": opened.upload_id,
                        "path": entry.path,
                        "offset": 0,
                        "expected_size": entry.size,
                    }
                    uploads[entry.path] = upload
            assert upload is not None
            offset = int(upload.get("offset") or 0)
            if offset < 0 or offset > entry.size:
                raise SourceChanged(
                    f"server acknowledged offset {offset} for {entry.path}"
                    " which is outside the recorded size"
                )
            self.progressf(f"Uploading {entry.path} ({entry.size} bytes)")
            revision = self._upload_file(
                state,
                store,
                entry,
                str(upload.get("upload_id") or ""),
                offset,
                revision,
            )
            verify_local(entry)
            completed[entry.path] = {
                "path": entry.path,
                "size": entry.size,
                "sha256": entry.sha256,
            }
            uploads.pop(entry.path, None)
            state.uploads.pop(entry.path, None)
            store.save(state)

        latest = self._inspect_submission(state.submission_id)
        final = {str(item.get("path") or ""): item for item in latest.files}
        for entry in state.files:
            item = final.get(entry.path)
            if (
                item is None
                or int(item.get("size") or -1) != entry.size
                or str(item.get("sha256") or "") != entry.sha256
            ):
                raise SourceChanged(
                    "the server does not have the recorded bytes for"
                    f" {entry.path}; resume the deployment"
                )
        if latest.limit_hit:
            raise ValueError("submission metadata did not fit in the inspection limit")
        if latest.submission_revision > revision:
            revision = latest.submission_revision
        state.submission_revision = revision
        store.save(state)
        return latest

    def _upload_file(
        self,
        state: State,
        store: StateStore,
        entry: inventory.Entry,
        upload_id: str,
        offset: int,
        revision: int,
    ) -> int:
        chunk_size = self.chunk_size()
        limit_retried = False
        while True:
            complete = offset == entry.size
            chunk = b""
            if not complete:
                remaining = entry.size - offset
                size = min(chunk_size, remaining)
                try:
                    with open(entry.local, "rb") as handle:
                        handle.seek(offset)
                        chunk = handle.read(size)
                except OSError as exc:
                    raise SourceChanged(f"{entry.path} is no longer readable") from exc
                if len(chunk) != size:
                    raise SourceChanged(f"{entry.path} changed during upload")
                complete = offset + len(chunk) == entry.size
            try:
                result = self._retry(
                    lambda: self.api.append_upload_chunk(
                        state.submission_id,
                        upload_id,
                        offset,
                        revision,
                        complete,
                        chunk,
                    )
                )
            except Exception as error:  # noqa: BLE001 - classified below
                code = api.error_code(error)
                if code in {"upload_offset_conflict", "version_conflict"}:
                    latest = self._inspect_submission(state.submission_id)
                    revision = latest.submission_revision
                    for item in latest.files:
                        if str(item.get("path") or "") == entry.path:
                            if (
                                int(item.get("size") or -1) != entry.size
                                or str(item.get("sha256") or "") != entry.sha256
                            ):
                                raise SourceChanged(
                                    "the server holds different bytes for"
                                    f" {entry.path}"
                                ) from error
                            return revision
                    for item in latest.uploads:
                        if str(item.get("path") or "") != entry.path:
                            continue
                        following = int(item.get("offset") or 0)
                        if following < 0 or following > entry.size:
                            raise SourceChanged(
                                f"server acknowledged offset {following} for"
                                f" {entry.path}"
                            ) from error
                        offset = following
                        upload_id = str(item.get("upload_id") or "")
                        break
                    continue
                if is_transport(error):
                    try:
                        latest = self._inspect_submission(state.submission_id)
                    except Exception:  # noqa: BLE001 - original error wins
                        latest = None
                    if latest is not None:
                        revision = latest.submission_revision
                        for item in latest.files:
                            if (
                                str(item.get("path") or "") == entry.path
                                and int(item.get("size") or -1) == entry.size
                                and str(item.get("sha256") or "") == entry.sha256
                            ):
                                return latest.submission_revision
                        for item in latest.uploads:
                            if str(item.get("path") or "") != entry.path:
                                continue
                            following = int(item.get("offset") or 0)
                            if offset < following <= entry.size:
                                offset = following
                                upload_id = str(item.get("upload_id") or "")
                                break
                        else:
                            raise ValueError(
                                f"upload {entry.path}: {error}"
                                " (run easley-cli resume to continue)"
                            ) from error
                        continue
                    raise ValueError(
                        f"upload {entry.path}: {error}"
                        " (run easley-cli resume to continue)"
                    ) from error
                if api.http_status(error) == 413 and not limit_retried:
                    limit_retried = True
                    self.caps = self.api.capabilities()
                    chunk_size = self.chunk_size()
                    continue
                raise ValueError(f"upload {entry.path}: {error}") from error
            if result.submission_revision > revision:
                revision = result.submission_revision
            if result.complete:
                latest = self._inspect_submission(state.submission_id)
                for item in latest.files:
                    if str(item.get("path") or "") != entry.path:
                        continue
                    if (
                        int(item.get("size") or -1) != entry.size
                        or str(item.get("sha256") or "") != entry.sha256
                    ):
                        raise SourceChanged(
                            f"server stored different bytes for {entry.path}"
                        )
                    state.submission_revision = latest.submission_revision
                    store.save(state)
                    return latest.submission_revision
                raise ValueError(
                    f"server completed {entry.path} without recording the"
                    " file; run easley-cli resume"
                )
            if result.next_offset <= offset:
                raise ValueError(
                    f"server acknowledged no progress for {entry.path} at"
                    f" offset {offset}"
                )
            if result.next_offset != offset + len(chunk):
                try:
                    latest = self._inspect_submission(state.submission_id)
                except Exception:  # noqa: BLE001 - keep the mismatch error
                    latest = None
                if latest is not None:
                    for item in latest.files:
                        if (
                            str(item.get("path") or "") == entry.path
                            and int(item.get("size") or -1) == entry.size
                            and str(item.get("sha256") or "") == entry.sha256
                        ):
                            return latest.submission_revision
                raise ValueError(
                    f"server acknowledged offset {result.next_offset} for"
                    f" {entry.path} after a {len(chunk)}-byte chunk; run"
                    " easley-cli resume"
                )
            offset = result.next_offset

    def _publish(self, state: State, store: StateStore, request: Request) -> Result:
        self._scan_and_limit(state, False)
        if not state.publish_request_id:
            request_id, created = self.new_id("publish")
            state.publish_request_id = request_id
            state.publish_request_at = created
            state.publish_expected_revision = state.submission_revision
            store.save(state)
        published = self._publish_with_recovery(state)
        self._apply_publish(state, published)
        store.save(state)
        result = Result(
            app=published.app,
            version=published.version,
            submission_id=state.submission_id,
            app_id=state.app_id,
        )
        if not published.deployment_requested:
            self._refresh_app(result, state.app_id, state.published_version)
            if result.check is None:
                result.check = release_check(
                    state.app_id, result.app, state.published_version
                )
            store.remove(state)
            return result
        return self._observe_published(result, state, store, request)

    def _publish_with_recovery(self, state: State) -> PublishResult:
        expected = state.publish_expected_revision or state.submission_revision
        last: Exception | None = None
        for attempt in range(4):
            try:
                return self.api.publish_submission(
                    state.submission_id,
                    expected,
                    state.publish_request_id,
                    app_id=state.app_id,
                    version=state.base_version + 1,
                )
            except Exception as error:  # noqa: BLE001 - classified below
                last = error
                if api.error_code(error) in {
                    "request_id_reused",
                    "version_conflict",
                } or api.http_status(error) in {404, 410}:
                    recovered = self._recover_publish_or_none(state)
                    if recovered is not None:
                        return recovered
                    raise
                if not is_transport(error) and not api.retryable(error):
                    raise
                recovered = self._recover_publish_or_none(state)
                if recovered is not None:
                    return recovered
                time.sleep(0.25 * (attempt + 1))
        message = (
            "publish source may have been accepted; run easley-cli resume"
        )
        code = api.error_code(last) if last is not None else ""
        if code:
            message += f" ({code})"
        if isinstance(last, TimeoutError):
            raise TimeoutError(message) from last
        raise ValueError(message) from last

    def _resolve_publish(self, state: State, store: StateStore) -> bool:
        if not state.publish_request_id or not state.submission_id:
            return False
        try:
            receipt = self._inspect_receipt(state)
        except Exception:  # noqa: BLE001 - fall through to replay
            receipt = None
        if receipt is not None and receipt.get("success"):
            self._apply_receipt(state, receipt)
            store.save(state)
            return True
        expected = state.publish_expected_revision or state.submission_revision
        try:
            published = self._retry(
                lambda: self.api.publish_submission(
                    state.submission_id,
                    expected,
                    state.publish_request_id,
                    app_id=state.app_id,
                    version=state.base_version + 1,
                )
            )
        except Exception as error:  # noqa: BLE001 - inspect receipt first
            try:
                receipt = self._inspect_receipt(state)
            except Exception:  # noqa: BLE001 - keep replay error
                receipt = None
            if receipt is not None and receipt.get("success"):
                self._apply_receipt(state, receipt)
                store.save(state)
                return True
            message = (
                "resolve persisted publish: the request may have been"
                " accepted; run easley-cli resume"
            )
            code = api.error_code(error)
            if code:
                message += f" ({code})"
            raise ValueError(message) from error
        self._apply_publish(state, published)
        store.save(state)
        return True

    def _inspect_receipt(self, state: State) -> dict | None:
        inspection = self.api.inspect_receipt(
            state.submission_id, "publish", state.publish_request_id
        )
        receipt = inspection.receipt
        if receipt is None or receipt.get("success") is False:
            return None
        version = receipt.get("version")
        operation_id = receipt.get("deployment_operation_id", 0)
        if (
            receipt.get("success") is not True
            or receipt.get("method") != "publish"
            or receipt.get("app_id") != state.app_id
            or inspection.app_id != state.app_id
            or inspection.submission_id != state.submission_id
            or type(version) is not int
            or version != state.base_version + 1
            or type(operation_id) is not int
            or operation_id < 0
            or receipt.get("deployment_requested") is not (operation_id > 0)
        ):
            raise ValueError("publish receipt did not identify the accepted source and operation")
        return receipt

    def _recover_publish_or_none(self, state: State) -> PublishResult | None:
        try:
            return self._recover_publish(state)
        except Exception:  # noqa: BLE001 - caller keeps its original error
            return None

    def _recover_publish(self, state: State) -> PublishResult | None:
        receipt = self._inspect_receipt(state)
        if receipt is None or not receipt.get("success"):
            return None
        app = self.api.get_app(state.app_id)
        operation_id = int(receipt.get("deployment_operation_id") or 0)
        return PublishResult(
            publish={
                "submission_id": state.submission_id,
                "app_id": state.app_id,
                "version": int(receipt.get("version") or 0),
                "replayed": True,
                "source_outcome": "accepted",
                "deployment_requested": bool(receipt.get("deployment_requested")),
                "deployment_operation_id": operation_id,
                "app": app.to_mapping(),
            },
            status=202,
            operation_id=operation_id,
        )

    def _apply_publish(self, state: State, published: PublishResult) -> None:
        state.published_version = published.version
        state.deployment_requested = published.deployment_requested
        state.operation_id = published.operation_id
        state.phase = "published"

    def _apply_receipt(self, state: State, receipt: dict) -> None:
        state.published_version = int(receipt.get("version") or 0)
        state.deployment_requested = bool(receipt.get("deployment_requested"))
        state.operation_id = int(receipt.get("deployment_operation_id") or 0)
        state.phase = "published"

    def _finish_published(
        self, state: State, store: StateStore, request: Request
    ) -> Result:
        result = Result(
            version=state.published_version,
            submission_id=state.submission_id,
            app_id=state.app_id,
        )
        if not state.deployment_requested and state.operation_id == 0:
            self._refresh_app(result, state.app_id, state.published_version)
            store.remove(state)
            return result
        return self._observe_published(result, state, store, request)

    def _observe_published(
        self, result: Result, state: State, store: StateStore, request: Request,
    ) -> Result:
        """Observe the recorded deployment without changing its publish identity."""
        if state.operation_id == 0:
            raise _with_result(
                ValueError(
                    "publish was accepted but the server did not provide the"
                    " deployment operation reference; inspect status before"
                    " deploying again"
                ),
                result,
            )
        result.operation = Operation(
            id=state.operation_id, app_id=state.app_id, kind="deploy",
            state="unknown", source_version=state.published_version,
        )
        try:
            operation = (
                self.wait_operation(
                    state.app_id, state.operation_id, request.timeout,
                    kind="deploy", source_version=state.published_version,
                )
                if request.wait else self.api.get_operation(
                    state.app_id, state.operation_id,
                    kind="deploy", source_version=state.published_version,
                )
            )
        except WaitTimeout as error:
            result.operation = getattr(error, "result", None) or result.operation
            result.wait_timed_out = True
            mark_unverified(result, state.app_id, error, state.published_version)
            raise _with_result(error, result) from None
        except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired) as error:
            result.operation = getattr(error, "result", None) or result.operation
            mark_unverified(result, state.app_id, error, state.published_version)
            raise _with_result(error, result) from None
        result.operation = operation
        try:
            self._refresh_app(result, state.app_id, state.published_version)
        except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired) as error:
            if operation.terminal() and not operation.successful():
                raise _with_result(operation_error(operation), result) from error
            raise
        if operation.terminal():
            store.remove(state)
            if not operation.successful():
                raise _with_result(operation_error(operation), result)
            if state.deployment_requested and not result.check.get("verified"):
                raise _with_result(
                    ServingVersionMismatch(
                        state.published_version, serving_version(result.app)
                    ),
                    result,
                )
        return result

    def _refresh_app(
        self, result: Result, app_id: str, expected_version: int = 0,
    ) -> None:
        try:
            result.app = self.api.get_app(app_id)
        except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired) as error:
            mark_unverified(result, app_id, error, expected_version)
            raise _with_result(error, result) from None
        result.check = release_check(app_id, result.app, expected_version)

    def _reset_expired(
        self,
        state: State,
        store: StateStore,
        app: App,
        request: Request,
    ) -> Result:
        if app.source_version != state.base_version:
            raise ValueError(
                "the server no longer retains this submission and the app"
                f" source changed from {state.base_version} to"
                f" {app.source_version}; run easley-cli deploy --app"
                f" {state.app_id} again"
            )
        self.progressf(
            "The staged submission expired; starting a new submission for"
            " the same app"
        )
        state.submission_id = ""
        state.submission_revision = 0
        state.begin_request_id = ""
        state.publish_request_id = ""
        state.publish_expected_revision = 0
        state.deployment_requested = False
        state.published_version = 0
        state.operation_id = 0
        state.phase = "created"
        state.files = []
        state.inventory_hash = ""
        state.uploads = {}
        store.save(state)
        following = Request(
            app_id=state.app_id,
            expected_base_version=request.expected_base_version,
            wait=request.wait,
            dry_run=False,
            resume=request.resume,
            timeout=request.timeout,
        )
        return self.run(following)

    def poll_delay(self, operation: Operation | None, remaining: float) -> float:
        if operation is not None and operation.poll_after_ms > 0:
            delay = min(operation.poll_after_ms, 30_000) / 1000.0
        else:
            delay = self.poll_seconds()
        return min(delay if delay > 0 else 2.0, remaining)

    def wait_operation(
        self, app_id: str, operation_id: int, timeout: float | None = None,
        *, kind: str = "", source_version: int = 0,
    ) -> Operation:
        if timeout is not None:
            seconds = timeout
        elif self.timeout is not None:
            seconds = self.timeout
        else:
            seconds = 30 * 60
        if seconds < 0:
            seconds = 0.0
        deadline = time.monotonic() + seconds
        last: Operation | None = None
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                operation = self.api.get_operation(
                    app_id, operation_id, timeout=remaining,
                    kind=kind, source_version=source_version,
                )
                last = operation
                if operation.terminal():
                    return operation
                self.progressf(f"Operation {operation.id} {operation.state}")
            except api.ApiError as error:
                if not api.retryable(error):
                    error.result = last
                    raise
            except (TransportError, TimeoutError):
                pass
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(self.poll_delay(last, remaining))
        error = WaitTimeout("wait timed out; the operation continues on the server")
        error.result = last
        raise error

    # Lifecycle actions, visibility, cancel and restore.

    def action(self, request: ActionRequest) -> Result:
        if request.action not in {"start", "stop", "delete", "retry"}:
            raise ValueError(f'unsupported action "{request.action}"')
        if not request.app_id:
            raise ValueError("--app is required")
        if request.action == "delete" and not request.yes:
            raise ValueError("delete requires --yes")
        server = self.api.base_url()
        store = ActionStore(self.config_dir)
        intent = store.load(server, self.context, request.app_id, request.action)
        app: App | None = None
        if intent is None:
            app = self.api.get_app(request.app_id)
            expected = (
                app.control_revision
                if request.expected_revision is None else request.expected_revision
            )
            request_id, created = self.new_id(request.action)
            intent, _ = store.save_if_absent(
                ActionIntent(
                    server=server,
                    context=self.context,
                    app_id=request.app_id,
                    action=request.action,
                    expected_revision=expected,
                    request_id=request_id,
                    request_created_at=created,
                )
            )
        if (
            request.expected_revision is not None
            and request.expected_revision != intent.expected_revision
        ):
            raise ValueError(
                f"pending {intent.action} for app {intent.app_id} uses expected"
                f" revision {intent.expected_revision}; rerun with"
                f" --expected-revision {intent.expected_revision} to replay it,"
                " or resolve that pending action before using a different"
                " revision"
            )
        try:
            operation = self._replay_action(intent)
        except Exception as error:  # noqa: BLE001 - classify contract outcomes
            if lifecycle_rejected(error):
                store.remove(intent)
            raise
        store.remove(intent)
        result = Result(app=app, operation=operation, app_id=request.app_id)
        if not request.wait:
            return result
        accepted_version = operation.source_version
        verifies_release = request.action in {"start", "retry"}
        expected_version = accepted_version if verifies_release else 0
        try:
            operation = self.wait_operation(
                request.app_id, operation.id, request.timeout,
                kind=request.action, source_version=accepted_version,
            )
        except WaitTimeout as error:
            result.operation = getattr(error, "result", result.operation) or operation
            result.wait_timed_out = True
            mark_unverified(result, request.app_id, error, expected_version)
            raise _with_result(error, result) from None
        except (
            api.ApiError,
            TransportError,
            TimeoutError,
            ValueError,
            LoginRequired,
        ) as error:
            result.operation = getattr(error, "result", result.operation) or operation
            mark_unverified(result, request.app_id, error, expected_version)
            raise _with_result(error, result) from None
        result.operation = operation
        if verifies_release:
            expected_version = operation.source_version
        if request.action != "delete":
            self._refresh_app(result, request.app_id, expected_version)
        if not operation.successful():
            raise _with_result(operation_error(operation), result)
        if (
            request.action != "delete"
            and expected_version > 0
            and not result.check.get("verified")
        ):
            raise _with_result(
                ServingVersionMismatch(
                    expected_version, serving_version(result.app)
                ),
                result,
            )
        if request.action == "delete":
            result.app = None
        return result

    def _replay_action(self, intent: ActionIntent) -> Operation:
        last: Exception | None = None
        for attempt in range(4):
            try:
                return self.api.app_action(
                    intent.app_id,
                    intent.action,
                    intent.expected_revision,
                    intent.request_id,
                    format_time(intent.request_created_at),
                )
            except Exception as error:  # noqa: BLE001 - retry classification
                last = error
                if lifecycle_rejected(error):
                    raise
                if not is_transport(error) and not api.retryable(error):
                    raise
            if attempt < 3:
                time.sleep(0.25 * (attempt + 1))
        message = (
            f"{intent.action} for app {intent.app_id} may have been accepted;"
            " rerun the same action to replay it"
        )
        code = api.error_code(last) if last is not None else ""
        if code:
            message += f" ({code})"
        if isinstance(last, TimeoutError):
            raise TimeoutError(message) from last
        raise ValueError(message) from last

    def visibility(self, app_id: str, public: bool) -> App:
        if not app_id:
            raise ValueError("--app is required")
        app = self.api.get_app(app_id)
        return self._retry(
            lambda: self.api.set_visibility(app_id, public, app.control_revision)
        )

    def cancel_submission(self, submission_id: str, yes: bool) -> Cancel:
        if not submission_id:
            raise ValueError("--submission is required")
        if not yes:
            raise ValueError("cancel requires --yes")
        inspection = self._inspect_submission(submission_id)
        if inspection.state == "cancelled":
            return Cancel(
                submission_id=submission_id,
                state=inspection.state,
                submission_revision=inspection.submission_revision,
            )
        request_id, _ = self.new_id("cancel")
        return self._retry(
            lambda: self.api.cancel_submission(
                submission_id,
                inspection.submission_revision,
                request_id,
            )
        )

    def restore(self, request: RestoreRequest) -> RestoreOutcome:
        if not request.app_id:
            raise ValueError("restore requires an app ID")
        if request.version <= 0:
            raise ValueError("--version must be a positive revision")
        server = self.api.base_url()
        store = ActionStore(self.config_dir)
        intent = store.load(server, self.context, request.app_id, "restore")
        if intent is None:
            app = self.api.get_app(request.app_id)
            request_id, created = self.new_id("restore")
            intent, _ = store.save_if_absent(
                ActionIntent(
                    server=server,
                    context=self.context,
                    app_id=request.app_id,
                    action="restore",
                    target_version=request.version,
                    base_version=app.source_version,
                    request_id=request_id,
                    request_created_at=created,
                )
            )
        if intent.target_version != request.version:
            raise ValueError(
                f"a pending restore to version {intent.target_version} is"
                " unfinished; rerun the same command to replay it"
            )
        try:
            published = self._replay_restore(intent)
        except Exception as error:  # noqa: BLE001 - rejected intents clear
            if restore_rejected(error):
                store.remove(intent)
            raise
        outcome = RestoreOutcome(
            app_id=intent.app_id,
            version=published.version,
            restored_from_version=intent.target_version,
            submission_id=published.submission_id,
            deployment_requested=published.deployment_requested,
        )
        try:
            if published.operation_id > 0:
                outcome.operation = Operation(
                    id=published.operation_id, app_id=intent.app_id, kind="deploy",
                    state="unknown", source_version=published.version,
                )
                outcome.operation = self.api.get_operation(
                    intent.app_id, published.operation_id,
                    kind="deploy", source_version=published.version,
                )
            outcome.app = self.api.get_app(intent.app_id)
            if outcome.app.source_version < published.version:
                raise ValueError("app response predates the accepted restore")
        except (api.ApiError, TransportError, TimeoutError, ValueError, LoginRequired) as error:
            mark_unverified(outcome, intent.app_id, error, published.version)
            raise _with_restore(error, outcome) from None
        outcome.check = release_check(intent.app_id, outcome.app, published.version)
        store.remove(intent)
        if (
            outcome.operation is not None
            and outcome.operation.terminal()
        ):
            if not outcome.operation.successful():
                raise _with_restore(operation_error(outcome.operation), outcome)
            if (
                outcome.deployment_requested
                and outcome.version > 0
                and not outcome.check.get("verified")
            ):
                raise _with_restore(
                    ServingVersionMismatch(
                        outcome.version, serving_version(outcome.app)
                    ),
                    outcome,
                )
        return outcome

    def _replay_restore(self, intent: ActionIntent) -> PublishResult:
        last: Exception | None = None
        for attempt in range(4):
            try:
                return self.api.restore(
                    intent.app_id,
                    intent.target_version,
                    intent.base_version,
                    intent.request_id,
                    format_time(intent.request_created_at),
                )
            except Exception as error:  # noqa: BLE001 - retry classification
                last = error
                if not is_transport(error) and not api.retryable(error):
                    raise
            if attempt < 3:
                time.sleep(0.25 * (attempt + 1))
        message = (
            f"restore for app {intent.app_id} may have been accepted; rerun"
            " the same restore to replay it"
        )
        code = api.error_code(last) if last is not None else ""
        if code:
            message += f" ({code})"
        if isinstance(last, TimeoutError):
            raise TimeoutError(message) from last
        raise ValueError(message) from last

    def _retry(self, function: Callable):
        last: Exception | None = None
        backoff = 0.25
        for _ in range(4):
            try:
                return function()
            except Exception as error:  # noqa: BLE001 - retry classification
                last = error
                if not is_transport(error):
                    raise
            time.sleep(backoff)
            backoff *= 2
        assert last is not None
        raise last


def lifecycle_rejected(error: BaseException) -> bool:
    """Classify a stable lifecycle rejection that proves no operation queued.

    Authorization failures, expired replays and malformed responses retain the
    intent so a later replay can reconcile the uncertain send.
    """
    if not isinstance(error, api.ApiError) or error.retryable:
        return False
    return (error.status, error.code) in {
        (400, "invalid_request"),
        (409, "version_conflict"),
        (409, "request_id_reused"),
        (409, "lifecycle_busy"),
        (409, "app_deleting"),
        (409, "app_stopped"),
        (409, "operation_conflict"),
    }


def restore_rejected(error: BaseException) -> bool:
    if not isinstance(error, api.ApiError) or error.retryable:
        return False
    return (error.status, error.code) in {
        (400, "invalid_request"),
        (409, "version_conflict"),
        (409, "source_changed"),
        (409, "request_id_reused"),
        (413, "limit_exceeded"),
    }


def is_transport(error: BaseException) -> bool:
    if api.error_code(error) == api.WORKSPACE_APP_LIMIT_REACHED:
        return False
    if isinstance(error, api.ApiError):
        return error.retryable or error.status >= 500
    if isinstance(error, LoginRequired):
        return False
    return True


def is_expired(error: BaseException) -> bool:
    return api.http_status(error) in {404, 410}


def verify_local(entry: inventory.Entry) -> None:
    path = entry.local
    try:
        info = os.stat(path)
    except OSError as exc:
        raise SourceChanged(f"{entry.path} is no longer readable") from exc
    if not os.path.isfile(path) or info.st_size != entry.size:
        raise SourceChanged(f"{entry.path} changed size")
    hasher = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1 << 20)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError as exc:
        raise SourceChanged(f"{entry.path} is no longer readable") from exc
    if hasher.hexdigest() != entry.sha256:
        raise SourceChanged(f"{entry.path} changed content")


def clear_observed_state(
    directory: Path,
    server: str,
    context: str,
    root: str,
    app_id: str,
    operation: Operation | None,
) -> bool:
    if operation is None or not operation.terminal():
        return False
    store = StateStore(directory)
    try:
        state = store.load(server, context, root)
    except FileNotFoundError:
        return False
    if (
        state.app_id != app_id
        or state.phase != "published"
        or state.operation_id != operation.id
    ):
        return False
    store.remove(state)
    return True


def _attach(error: Exception, name: str, value: Any) -> Exception:
    setattr(error, name, value)
    return error


def _with_result(error: Exception, result: Result) -> Exception:
    return _attach(error, "result", result)


def _with_restore(error: Exception, outcome: RestoreOutcome) -> Exception:
    return _attach(error, "restore", outcome)
