"""Mint and redeem single-use app-origin handoffs.

Native app handoffs and custom-domain handoffs share this store interface. Codes
and browser bindings are raw secrets at this boundary; SQLite stores only their
SHA-256 hashes. Each mint and redemption rechecks the live control session and
binding inside one ``BEGIN IMMEDIATE`` transaction, so a reset, removal or
rebind that commits first refuses the handoff.

Callers resolve the app or custom binding from the request host before calling
these functions. The functions re-read the same binding from the store and fail
closed on any identity, generation or ownership mismatch.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit import AuditSource, record_history
from ..membership import is_removed
from ..store.database import Database
from ..store.models import (
    App,
    AppAccessKey,
    CustomDomain,
    CustomDomainGroup,
    CustomDomainHandoffCode,
    CustomDomainSession,
    HandoffCode,
    OAuthApiAccessLink,
    OAuthApiAppKeyLink,
    OAuthToken,
    Session as SessionRow,
    User,
)
from .credentials import (
    SESSION_TTL,
    Identity,
    control_session,
    hash_secret,
    is_active,
    new_site_session,
    new_token,
    site_session,
    stamp,
    utcnow,
)

__all__ = [
    "APP_KEY_TTL",
    "HANDOFF_TTL",
    "MAX_HANDOFF_PATH",
    "AppKeyIdentity",
    "HandoffBound",
    "HandoffError",
    "HandoffExpired",
    "HandoffInvalid",
    "HandoffNotFound",
    "HandoffRedemption",
    "HandoffStale",
    "HandoffUnauthorized",
    "app_key_by_hash",
    "authorize_app_key",
    "consume_custom_handoff",
    "consume_native_handoff",
    "create_app_key",
    "create_custom_handoff",
    "create_native_handoff",
    "custom_domain_session",
    "native_origin_session",
    "valid_handoff_path",
]

# Handoff codes live for five minutes and set a five-minute browser binding.
HANDOFF_TTL = timedelta(minutes=5)
# Safe app-relative continuations are capped at 2048 bytes.
MAX_HANDOFF_PATH = 2048
# Issued app keys share the fixed fifteen-minute window.
APP_KEY_TTL = timedelta(minutes=15)

_CONNECT_INTENT = "connect"


class HandoffError(Exception):
    """Base class for handoff and app-origin credential failures."""


class HandoffInvalid(HandoffError, ValueError):
    """The caller supplied an argument the handoff store rejects."""


class HandoffNotFound(HandoffError):
    """The code, app origin or binding no longer exists."""


class HandoffUnauthorized(HandoffError):
    """The control session or workspace membership no longer authorizes entry."""


class HandoffStale(HandoffError):
    """A custom-domain binding or generation changed before the write."""

    def __init__(self, message: str, *, path: str = "") -> None:
        super().__init__(message)
        self.path = path


class HandoffBound(HandoffError):
    """The code was issued to another browser binding."""

    def __init__(self, message: str, *, path: str = "") -> None:
        super().__init__(message)
        self.path = path


class HandoffExpired(HandoffError):
    """The code was already consumed or its lifetime elapsed."""

    def __init__(self, message: str, *, path: str = "") -> None:
        super().__init__(message)
        self.path = path


@dataclass(frozen=True, slots=True)
class HandoffRedemption:
    """One redeemed code and the host-only session it created."""

    path: str
    session: SessionRow
    token: str
    csrf: str


@dataclass(frozen=True, slots=True)
class AppKeyIdentity:
    """The app, member and key accepted for one app-key request."""

    key: AppAccessKey
    user: User
    app: App


def _resolve_now(now: datetime | None) -> datetime:
    value = utcnow() if now is None else now
    if value.tzinfo is None or value.utcoffset() is None:
        raise HandoffInvalid("Expected an aware timestamp")
    return value


def _check_lifetime(ttl: timedelta) -> None:
    if ttl <= timedelta(0):
        raise HandoffInvalid("Lifetime must be positive")


def _capped_expiry(moment: datetime, ttl: timedelta, *expiries: str) -> str:
    best = moment + ttl
    best_text = stamp(best)
    for expiry in expiries:
        if not expiry or is_active(expiry, best):
            continue
        try:
            parsed = datetime.fromisoformat(expiry)
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                continue
            parsed = parsed.astimezone(UTC)
        except (TypeError, ValueError, OverflowError):
            continue
        if parsed <= best:
            best = parsed
            best_text = expiry
    return best_text


def _delegated_parent(
    session: Session,
    token: OAuthToken,
    *,
    user_id: int,
    workspace_id: int,
    moment: datetime,
) -> tuple[bool, OAuthToken | None]:
    link = session.get(OAuthApiAccessLink, token.id)
    if link is None:
        return False, None
    if (
        link.workspace_id != workspace_id
        or token.user_id != user_id
        or token.kind != "access"
        or token.revoked_at is not None
        or not is_active(token.expires_at, moment)
    ):
        return True, None
    parent = session.get(OAuthToken, link.parent_token_id)
    if (
        parent is None
        or parent.kind != "access"
        or parent.revoked_at is not None
        or parent.user_id != user_id
        or not is_active(parent.expires_at, moment)
        or "mcp" not in parent.scope.split()
    ):
        return True, None
    return True, parent


def valid_handoff_path(path: str) -> bool:
    """Accept only an app-relative continuation with no scheme or escapes."""
    if not isinstance(path, str) or not path or len(path.encode()) > MAX_HANDOFF_PATH:
        return False
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        return False
    if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in path):
        return False
    lowered = path.lower()
    return not any(token in lowered for token in ("://", "%2f", "%5c", "%2e"))


def _app_live(app: App | None) -> bool:
    return app is not None and app.deleted_at is None and app.desired != "deleted"


def _valid_binding_hash(value: str) -> bool:
    """Accept the lowercase hex SHA-256 binding hash the control host receives."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _require_live_binding(
    session: Session,
    domain: CustomDomain | None,
    group: CustomDomainGroup | None,
    app_id: str,
    generation: int,
) -> None:
    """Recheck the live custom-domain binding and app ownership."""
    if (
        domain is None
        or group is None
        or domain.verified_at is None
        or group.verified_at is None
        or group.removed_at is not None
        or group.intent != _CONNECT_INTENT
        or group.app_id != app_id
        or not app_id
        or group.generation != generation
    ):
        raise HandoffStale("Custom-domain binding is not live")
    if domain.workspace_id != group.workspace_id:
        raise HandoffStale("Custom-domain workspace mismatch")
    app = session.get(App, app_id)
    if not _app_live(app) or app.workspace_id != group.workspace_id:
        raise HandoffStale("Custom-domain app is not live")


def create_native_handoff(
    db: Database,
    *,
    host: str,
    path: str,
    browser_binding_hash: str,
    control_token: str,
    now: datetime | None = None,
    ttl: timedelta = HANDOFF_TTL,
) -> str:
    """Mint one native app-origin code for a live control session and app host.

    ``host`` is the app's stored origin. ``browser_binding_hash`` is the value
    the control host received in the ``/enter`` query; the raw binding cookie
    stays on the app origin and never reaches this call. Returns the raw code.
    """
    if not host or not _valid_binding_hash(browser_binding_hash) or not control_token:
        raise HandoffInvalid("Native handoff requires host, binding hash and session")
    if not valid_handoff_path(path):
        raise HandoffInvalid("Handoff path is not a safe app-relative path")
    _check_lifetime(ttl)
    moment = _resolve_now(now)
    with db.write() as session:
        identity = control_session(session, control_token, moment)
        if identity is None or is_removed(session, identity.user.id):
            raise HandoffUnauthorized("Control session is not live")
        app = session.execute(
            select(App).where(App.origin == host)
        ).scalar_one_or_none()
        if (
            not _app_live(app)
            or app.workspace_id != identity.workspace.id
        ):
            raise HandoffNotFound("App origin was not found")
        code = new_token()
        session.add(
            HandoffCode(
                code_hash=hash_secret(code),
                host=host,
                path=path,
                browser_binding_hash=browser_binding_hash,
                user_id=identity.user.id,
                consumed_at=None,
                expires_at=stamp(moment + ttl),
            )
        )
    return code


def consume_native_handoff(
    db: Database,
    *,
    code: str,
    host: str,
    browser_binding: str,
    now: datetime | None = None,
    session_ttl: timedelta = SESSION_TTL,
) -> HandoffRedemption:
    """Consume one native code and create its host-only site session.

    A wrong browser binding or a consumed or expired code is rejected without
    creating a session. The consuming update, the app and membership recheck and
    the session insert share one immediate transaction.
    """
    if not code or not host or not browser_binding:
        raise HandoffInvalid("Native redemption requires code, host and binding")
    _check_lifetime(session_ttl)
    moment = _resolve_now(now)
    with db.write() as session:
        row = session.get(HandoffCode, hash_secret(code))
        if row is None:
            raise HandoffNotFound("Handoff code was not found")
        path = row.path
        if row.host != host or row.browser_binding_hash != hash_secret(
            browser_binding
        ):
            raise HandoffBound("Handoff code is bound to another browser", path=path)
        if row.consumed_at is not None or not is_active(row.expires_at, moment):
            raise HandoffExpired("Handoff code expired", path=path)
        if not valid_handoff_path(path):
            raise HandoffNotFound("Handoff path is not usable", path=path)
        app = session.execute(
            select(App).where(App.origin == host)
        ).scalar_one_or_none()
        user = session.get(User, row.user_id)
        if (
            not _app_live(app)
            or user is None
            or is_removed(session, user.id)
            or user.workspace_id != app.workspace_id
        ):
            raise HandoffNotFound("App origin was not found", path=path)
        row.consumed_at = stamp(moment)
        site, token, csrf = new_site_session(row.user_id, host, moment, session_ttl)
        session.add(site)
    return HandoffRedemption(path=path, session=site, token=token, csrf=csrf)


def create_custom_handoff(
    db: Database,
    *,
    binding_id: str,
    hostname: str,
    path: str,
    browser_binding_hash: str,
    control_token: str,
    now: datetime | None = None,
    ttl: timedelta = HANDOFF_TTL,
) -> str:
    """Mint one custom-origin code for the exact stored hostname row.

    ``browser_binding_hash`` is the value the control host received in the
    ``/enter`` query; the raw binding cookie stays on the custom origin. The
    hostname row, registration, app, workspace, generation and live control
    session are all rechecked in the write transaction. Returns the raw code.
    """
    if (
        not binding_id
        or not hostname
        or not _valid_binding_hash(browser_binding_hash)
        or not control_token
    ):
        raise HandoffInvalid(
            "Custom handoff requires binding, hostname, binding hash and session"
        )
    if not valid_handoff_path(path):
        raise HandoffInvalid("Handoff path is not a safe app-relative path")
    _check_lifetime(ttl)
    moment = _resolve_now(now)
    with db.write() as session:
        identity = control_session(session, control_token, moment)
        if identity is None or is_removed(session, identity.user.id):
            raise HandoffUnauthorized("Control session is not live")
        domain = session.get(CustomDomain, binding_id)
        if domain is None:
            raise HandoffNotFound("Custom-domain binding was not found")
        if domain.hostname != hostname:
            raise HandoffStale("Custom-domain hostname does not match")
        group = session.get(CustomDomainGroup, domain.group_id)
        if group is None or group.workspace_id != identity.workspace.id:
            raise HandoffUnauthorized("Workspace does not own this binding")
        _require_live_binding(session, domain, group, group.app_id, group.generation)
        code = new_token()
        code_hash = hash_secret(code)
        session.add(
            HandoffCode(
                code_hash=code_hash,
                host=hostname,
                path=path,
                browser_binding_hash=browser_binding_hash,
                user_id=identity.user.id,
                consumed_at=None,
                expires_at=stamp(moment + ttl),
            )
        )
        # The sidecar references the native row and has no ORM relationship, so
        # write the parent first.
        session.flush()
        session.add(
            CustomDomainHandoffCode(
                code_hash=code_hash,
                workspace_id=group.workspace_id,
                domain_id=domain.id,
                group_id=group.id,
                hostname=domain.hostname,
                app_id=group.app_id,
                generation=group.generation,
                created_at=stamp(moment),
            )
        )
    return code


def consume_custom_handoff(
    db: Database,
    *,
    code: str,
    hostname: str,
    binding_id: str,
    generation: int,
    browser_binding: str,
    now: datetime | None = None,
    session_ttl: timedelta = SESSION_TTL,
) -> HandoffRedemption:
    """Consume one custom-origin code and create its bound host-only session.

    Redemption rechecks the sidecar, hostname, binding id, generation, live
    registration, app workspace and member workspace before inserting the
    session and its ``custom_domain_sessions`` binding row.
    """
    if not code or not hostname or not binding_id or not browser_binding:
        raise HandoffInvalid(
            "Custom redemption requires code, hostname, binding and browser binding"
        )
    if generation < 1:
        raise HandoffInvalid("Custom redemption requires a positive generation")
    _check_lifetime(session_ttl)
    moment = _resolve_now(now)
    with db.write() as session:
        row = session.get(HandoffCode, hash_secret(code))
        if row is None:
            raise HandoffNotFound("Handoff code was not found")
        path = row.path
        if row.host != hostname or row.browser_binding_hash != hash_secret(
            browser_binding
        ):
            raise HandoffBound("Handoff code is bound to another browser", path=path)
        if row.consumed_at is not None or not is_active(row.expires_at, moment):
            raise HandoffExpired("Handoff code expired", path=path)
        if not valid_handoff_path(path):
            raise HandoffNotFound("Handoff path is not usable", path=path)
        sidecar = session.get(CustomDomainHandoffCode, row.code_hash)
        if sidecar is None:
            raise HandoffNotFound("Custom handoff binding was not found", path=path)
        if (
            sidecar.hostname != hostname
            or sidecar.domain_id != binding_id
            or sidecar.generation != generation
        ):
            raise HandoffStale("Custom handoff binding changed", path=path)
        domain = session.get(CustomDomain, sidecar.domain_id)
        if (
            domain is None
            or domain.hostname != hostname
            or domain.workspace_id != sidecar.workspace_id
        ):
            raise HandoffStale("Custom hostname changed", path=path)
        group = session.get(CustomDomainGroup, sidecar.group_id)
        if group is None or group.workspace_id != sidecar.workspace_id:
            raise HandoffStale("Custom-domain registration changed", path=path)
        _require_live_binding(session, domain, group, sidecar.app_id, sidecar.generation)
        user = session.get(User, row.user_id)
        if (
            user is None
            or is_removed(session, user.id)
            or user.workspace_id != sidecar.workspace_id
        ):
            raise HandoffUnauthorized("Workspace no longer owns this member")
        row.consumed_at = stamp(moment)
        site, token, csrf = new_site_session(
            row.user_id, hostname, moment, session_ttl
        )
        session.add(site)
        # The sidecar references the site session with no ORM relationship.
        session.flush()
        session.add(
            CustomDomainSession(
                session_id=site.id,
                workspace_id=sidecar.workspace_id,
                domain_id=sidecar.domain_id,
                group_id=sidecar.group_id,
                hostname=sidecar.hostname,
                app_id=sidecar.app_id,
                generation=sidecar.generation,
                created_at=stamp(moment),
            )
        )
    return HandoffRedemption(path=path, session=site, token=token, csrf=csrf)


def native_origin_session(
    db: Database,
    *,
    token: str,
    host: str,
    workspace_id: int,
    now: datetime | None = None,
) -> Identity | None:
    """Accept only a live site session for the exact native app origin."""
    if not token or not host or workspace_id < 1:
        return None
    moment = _resolve_now(now)
    with db.read() as session:
        identity = site_session(session, token, host, moment)
        if identity is None or identity.workspace.id != workspace_id:
            return None
        app = session.execute(
            select(App).where(App.origin == host)
        ).scalar_one_or_none()
        if (
            not _app_live(app)
            or app.workspace_id != workspace_id
        ):
            return None
    return identity


def custom_domain_session(
    db: Database,
    *,
    token: str,
    hostname: str,
    binding_id: str,
    generation: int,
    now: datetime | None = None,
) -> Identity | None:
    """Accept only a live custom-origin session bound to the exact generation."""
    if not token or not hostname or not binding_id or generation < 1:
        return None
    moment = _resolve_now(now)
    with db.read() as session:
        identity = site_session(session, token, hostname, moment)
        if identity is None:
            return None
        sidecar = session.get(CustomDomainSession, identity.session.id)
        if (
            sidecar is None
            or sidecar.domain_id != binding_id
            or sidecar.hostname != hostname
            or sidecar.generation != generation
            or sidecar.workspace_id != identity.workspace.id
            or not sidecar.app_id
        ):
            return None
        domain = session.get(CustomDomain, sidecar.domain_id)
        if (
            domain is None
            or domain.hostname != hostname
            or domain.workspace_id != identity.workspace.id
        ):
            return None
        group = session.get(CustomDomainGroup, sidecar.group_id)
        if group is None or group.workspace_id != identity.workspace.id:
            return None
        try:
            _require_live_binding(
                session, domain, group, sidecar.app_id, sidecar.generation
            )
        except HandoffStale:
            return None
    return identity


def create_app_key(
    db: Database,
    *,
    app_id: str,
    workspace_id: int,
    user_id: int,
    now: datetime | None = None,
    ttl: timedelta = APP_KEY_TTL,
    token_id: int = 0,
    audit_source: AuditSource = "unknown",
) -> tuple[str, AppAccessKey]:
    """Mint one hashed app key and return it with its stored row.

    The app must still belong to the workspace and must not be deleting, and the
    user must still be a member of that workspace; both are rechecked in the
    write transaction. A positive ``token_id`` must identify a live OAuth access
    token for the same user.
    """
    if not app_id or workspace_id < 1 or user_id < 1 or token_id < 0:
        raise HandoffInvalid("App key requires an app, workspace and member")
    _check_lifetime(ttl)
    moment = _resolve_now(now)
    with db.write() as session:
        app = session.get(App, app_id)
        if not _app_live(app) or app.workspace_id != workspace_id:
            raise HandoffNotFound("App was not found")
        member = session.get(User, user_id)
        if (
            member is None
            or is_removed(session, member.id)
            or member.workspace_id != workspace_id
        ):
            raise HandoffUnauthorized("Member does not belong to the workspace")
        delegated_token = None
        parent = None
        if token_id > 0:
            token = session.get(OAuthToken, token_id)
            if (
                token is None
                or token.user_id != user_id
                or token.kind != "access"
                or token.revoked_at is not None
                or not is_active(token.expires_at, moment)
            ):
                raise HandoffUnauthorized("Access token is not live")
            delegated, parent = _delegated_parent(
                session,
                token,
                user_id=user_id,
                workspace_id=workspace_id,
                moment=moment,
            )
            if delegated and parent is None:
                raise HandoffUnauthorized("Access token is not live")
            if delegated:
                delegated_token = token
        key = new_token()
        expires_at = stamp(moment + ttl)
        if delegated_token is not None and parent is not None:
            expires_at = _capped_expiry(
                moment, ttl, delegated_token.expires_at, parent.expires_at
            )
        row = AppAccessKey(
            key_hash=hash_secret(key),
            user_id=user_id,
            workspace_id=workspace_id,
            app_id=app_id,
            expires_at=expires_at,
            created_at=stamp(moment),
        )
        session.add(row)
        if delegated_token is not None:
            session.flush()
            session.add(
                OAuthApiAppKeyLink(
                    key_hash=row.key_hash,
                    token_id=delegated_token.id,
                    workspace_id=workspace_id,
                    created_at=stamp(moment),
                )
            )
        record_history(
            session, workspace_id, user_id, "app_key_issued", moment,
            detail=app_id, source=audit_source, app_id=app_id,
        )
    return key, row


def app_key_by_hash(db: Database, key_hash: str) -> AppAccessKey | None:
    """Read one app key by its stored hash; callers enforce expiry and binding."""
    if not key_hash:
        return None
    with db.read() as session:
        return session.execute(
            select(AppAccessKey).where(AppAccessKey.key_hash == key_hash)
        ).scalar_one_or_none()


def authorize_app_key(
    db: Database,
    *,
    app_id: str,
    key: str,
    now: datetime | None = None,
) -> AppKeyIdentity | None:
    """Recheck one presented app key against its app, member and lifetime."""
    if not key or not app_id or len(key.encode()) > 256:
        return None
    moment = _resolve_now(now)
    with db.read() as session:
        row = session.execute(
            select(AppAccessKey).where(AppAccessKey.key_hash == hash_secret(key))
        ).scalar_one_or_none()
        if (
            row is None
            or row.app_id != app_id
            or not is_active(row.expires_at, moment)
        ):
            return None
        app = session.get(App, app_id)
        if (
            not _app_live(app)
            or app.workspace_id != row.workspace_id
        ):
            return None
        user = session.get(User, row.user_id)
        if (
            user is None
            or is_removed(session, user.id)
            or user.workspace_id != app.workspace_id
        ):
            return None
        delegated_key = session.get(OAuthApiAppKeyLink, row.key_hash)
        if delegated_key is not None:
            if delegated_key.workspace_id != row.workspace_id:
                return None
            token = session.get(OAuthToken, delegated_key.token_id)
            if token is None:
                return None
            delegated, parent = _delegated_parent(
                session,
                token,
                user_id=row.user_id,
                workspace_id=row.workspace_id,
                moment=moment,
            )
            if not delegated or parent is None:
                return None
    return AppKeyIdentity(key=row, user=user, app=app)
