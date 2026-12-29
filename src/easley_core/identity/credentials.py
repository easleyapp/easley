"""Session token formats, timestamp encoding and session lookups."""

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hmac import compare_digest

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..membership import active_member_condition
from ..store.models import Session as SessionRow
from ..store.models import User, Workspace

SESSION_TTL = timedelta(days=7)
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:[.,]([0-9]+))?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


def utcnow() -> datetime:
    return datetime.now(UTC)


def stamp(value: datetime) -> str:
    """Encode an aware datetime as UTC RFC 3339 with trimmed fractional seconds."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Expected an aware timestamp")
    value = value.astimezone(UTC)
    prefix = value.isoformat(timespec="seconds").removesuffix("+00:00")
    if value.microsecond:
        return f"{prefix}.{value.microsecond:06d}".rstrip("0") + "Z"
    return prefix + "Z"


def is_active(expires_at: str, now: datetime) -> bool:
    """Keep nanosecond expiries distinct from the same rounded microsecond."""
    try:
        parts = _TIMESTAMP.fullmatch(expires_at)
        if parts is None:
            return False
        if not expires_at.endswith("Z") and (
            int(expires_at[-5:-3]) > 23 or int(expires_at[-2:]) > 59
        ):
            return False
        expires = datetime.fromisoformat(expires_at)
        remainder = (parts[1] or "")[6:9]
        return expires > now or (
            expires == now and bool(remainder.strip("0"))
        )
    except (ValueError, TypeError, OverflowError):
        return False


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_hex(32)


def new_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


@dataclass(frozen=True, slots=True)
class Identity:
    session: SessionRow
    user: User
    workspace: Workspace


def _new_session(
    user_id: int, kind: str, host: str, now: datetime, ttl: timedelta
) -> tuple[SessionRow, str, str]:
    token, csrf = new_token(), new_token()
    row = SessionRow(
        id=hash_secret(token),
        user_id=user_id,
        kind=kind,
        host=host,
        csrf_hash=hash_secret(csrf),
        expires_at=stamp(now + ttl),
        created_at=stamp(now),
    )
    return row, token, csrf


def new_control_session(
    user_id: int, now: datetime, ttl: timedelta = SESSION_TTL
) -> tuple[SessionRow, str, str]:
    return _new_session(user_id, "app", "", now, ttl)


def new_site_session(
    user_id: int, host: str, now: datetime, ttl: timedelta = SESSION_TTL
) -> tuple[SessionRow, str, str]:
    if not host:
        raise ValueError("Site session requires its stored host")
    return _new_session(user_id, "site", host, now, ttl)


def _session_identity(
    session: Session, token: str, kind: str, host: str, now: datetime
) -> Identity | None:
    if not token:
        return None
    row = session.execute(
        select(SessionRow, User, Workspace)
        .join(User, SessionRow.user_id == User.id)
        .join(Workspace, User.workspace_id == Workspace.id)
        .where(
            SessionRow.id == hash_secret(token),
            SessionRow.kind == kind,
            SessionRow.host == host,
            Workspace.plan == "free",
            active_member_condition(User.id),
        )
    ).one_or_none()
    if row is None or not is_active(row[0].expires_at, now):
        return None
    return Identity(*row)


def control_session(session: Session, plain_token: str, now: datetime) -> Identity | None:
    return _session_identity(session, plain_token, "app", "", now)


def site_session(
    session: Session, plain_token: str, host: str, now: datetime
) -> Identity | None:
    if not host:
        return None
    return _session_identity(session, plain_token, "site", host, now)


def valid_csrf(identity: Identity, cookie: str, supplied: str) -> bool:
    """Bind the submitted proof to both the browser cookie and the session."""
    if not cookie or not supplied:
        return False
    return compare_digest(cookie.encode(), supplied.encode()) and compare_digest(
        identity.session.csrf_hash, hash_secret(supplied)
    )
