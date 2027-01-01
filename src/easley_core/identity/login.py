"""Email link and code sign-in for existing accounts and approved addresses.

Sign-in never creates an admitted domain workspace. It reuses an account,
activates an operator approval into a personal workspace, or joins the workspace
that owns the email's exact domain. Proofs are single-use and every new session
is committed with the sign-in it belongs to.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .. import workspace_policy
from ..audit import record_history, record_sign_in
from ..membership import is_removed
from ..store import models
from . import credentials
from .signup import (
    AdminPasswordRequired,
    CodeExpired,
    CodeMismatch,
    CodeNotFound,
    CodeTooMany,
    CodeUsed,
    DEFAULT_MEMBER_LIMIT,
    LinkExpired,
    LinkNotFound,
    LinkUsed,
    MemberLimitReached,
    MemberRemoved,
    PROOF_TTL,
    RESEND_COOLDOWN,
    SignInResult,
    StoreInconsistent,
    WorkspaceNotRegistered,
    _PERSONAL_DOMAINS,
    _admission,
    _email_domain,
    _issue_control_session,
    _now,
    _replace_proof_authority,
    _require_member_password_absent,
    _user,
    has_reservation,
    member_usage,
    normalize_email,
    sign_in,
    validate_return_to,
)

if TYPE_CHECKING:
    from ..store.database import Database

CODE_ATTEMPT_LIMIT = 5

@dataclass(frozen=True, slots=True)
class LoginStart:
    """Plaintext browser credentials and emailed proof for a new sign-in."""

    request_id: str
    link_token: str
    code: str
    email: str
    return_to: str
    oauth_request_id: str


@dataclass(frozen=True, slots=True)
class SignIn:
    """Plaintext session credentials issued by a completed sign-in."""

    session_token: str
    csrf_token: str
    user_id: int
    return_to: str
    login_request_id: str
    login_request_hash: str
    result: SignInResult


@dataclass(frozen=True, slots=True)
class LoginRequestView:
    """Stored login proof used by routes to keep the pending browser cookie."""

    id: str
    email: str
    return_to: str
    oauth_request_id: str
    tries: int
    consumed_at: str | None
    expires_at: str
    created_at: str


def login_eligible(
    db: Database,
    email: str,
    *,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
    now: datetime | None = None,
) -> str:
    """Return the normalized address when an emailed sign-in is allowed."""
    normalized = normalize_email(email)
    moment = _now(now)
    with db.read() as session:
        _require_sign_in_eligible(session, normalized, moment, member_limit)
    return normalized


def _reject_operator_email_sign_in(
    session: Session, user: models.User
) -> None:
    workspace = session.get(models.Workspace, user.workspace_id)
    if workspace is None:
        raise StoreInconsistent("account workspace is missing")
    if workspace_policy.get_policy(session, workspace).scope == "operator":
        raise AdminPasswordRequired(
            "administrator accounts sign in with their password at /admin/login"
        )


def _require_sign_in_eligible(
    session: Session, email: str, now: datetime, member_limit: int
) -> None:
    existing = _user(session, email)
    if existing is not None:
        if is_removed(session, existing.id):
            raise MemberRemoved("member access was removed")
        _reject_operator_email_sign_in(session, existing)
        return
    if _admission(session, email) is not None:
        return
    domain = _email_domain(email)
    if domain == "" or domain in _PERSONAL_DOMAINS:
        raise WorkspaceNotRegistered("workspace is not registered")
    workspace = workspace_policy.workspace_for_domain(session, domain)
    if workspace is None:
        raise WorkspaceNotRegistered("workspace is not registered")
    usage = member_usage(session, workspace, now, member_limit)
    if usage.remaining == 0 and not has_reservation(session, workspace, email, now):
        raise MemberLimitReached(usage.limit)


def _require_email_sign_in(session: Session, email: str) -> None:
    _require_member_password_absent(session, email)
    existing = _user(session, email)
    if existing is not None:
        if is_removed(session, existing.id):
            raise MemberRemoved("member access was removed")
        _reject_operator_email_sign_in(session, existing)


def start_login(
    db: Database,
    email: str,
    return_to: str = "",
    oauth_request_id: str = "",
    *,
    cooldown: timedelta = RESEND_COOLDOWN,
    ttl: timedelta = PROOF_TTL,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
    now: datetime | None = None,
) -> LoginStart:
    """Create a login request for an existing account or approved address."""
    normalized = normalize_email(email)
    target = validate_return_to(return_to)
    moment = _now(now)
    with db.read() as session:
        _require_sign_in_eligible(session, normalized, moment, member_limit)
    request_id = credentials.new_token()
    link_token = credentials.new_token()
    code = credentials.new_code()
    with db.write() as session:
        _require_email_sign_in(session, normalized)
        _replace_proof_authority(session, normalized, cooldown, moment)
        session.add(
            models.LoginRequest(
                id=credentials.hash_secret(request_id),
                token_hash=credentials.hash_secret(link_token),
                code_hash=credentials.hash_secret(code),
                email=normalized,
                return_to=target,
                oauth_request_id=oauth_request_id,
                tries=0,
                consumed_at=None,
                expires_at=credentials.stamp(moment + ttl),
                created_at=credentials.stamp(moment),
            )
        )
    return LoginStart(
        request_id=request_id,
        link_token=link_token,
        code=code,
        email=normalized,
        return_to=target,
        oauth_request_id=oauth_request_id,
    )


def sign_in_with_link(
    db: Database,
    token: str,
    *,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
    now: datetime | None = None,
) -> SignIn:
    """Consume an emailed link and issue one control session."""
    moment = _now(now)
    token_hash = credentials.hash_secret(token)
    with db.write() as session:
        request = session.scalar(
            select(models.LoginRequest).where(
                models.LoginRequest.token_hash == token_hash
            )
        )
        if request is None:
            raise LinkNotFound("link not found")
        failure = _proof_failure(request, moment)
        if failure:
            _record_proof_failure(session, request.email, moment, "email_link", failure)
        else:
            _require_email_sign_in(session, request.email)
            result = sign_in(session, request.email, moment, member_limit)
            if not _consume_request(session, request.id, moment):
                raise LinkUsed("link already used")
            session_token, csrf_token = _issue_control_session(
                session, result.user.id, moment
            )
            record_sign_in(session, result.user, moment, "email_link")
            return SignIn(
                session_token=session_token,
                csrf_token=csrf_token,
                user_id=result.user.id,
                return_to=request.return_to,
                login_request_id="",
                login_request_hash=request.id,
                result=result,
            )
    if failure == "used_proof":
        raise LinkUsed("link already used")
    raise LinkExpired("link expired")


def _proof_failure(request: models.LoginRequest, now: datetime) -> str:
    if request.consumed_at is not None:
        return "used_proof"
    if not credentials.is_active(request.expires_at, now):
        return "expired_proof"
    return ""


def _record_proof_failure(
    session: Session, email: str, now: datetime, method: str, reason: str,
) -> None:
    user = _user(session, email)
    if user is not None and not is_removed(session, user.id):
        record_sign_in(session, user, now, method, reason=reason)


def _consume_request(session: Session, request_id: str, now: datetime) -> bool:
    return session.execute(
        update(models.LoginRequest)
        .where(models.LoginRequest.id == request_id, models.LoginRequest.consumed_at.is_(None))
        .values(consumed_at=credentials.stamp(now))
    ).rowcount == 1


def sign_in_with_code(
    db: Database,
    request_id: str,
    code: str,
    *,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
    now: datetime | None = None,
) -> SignIn:
    """Verify an emailed code and issue one control session."""
    moment = _now(now)
    id_hash = credentials.hash_secret(request_id)
    code_hash = credentials.hash_secret(code)
    with db.write() as session:
        request = session.scalar(
            select(models.LoginRequest).where(models.LoginRequest.id == id_hash)
        )
        if request is None:
            raise CodeNotFound("login request not found")
        failure = _proof_failure(request, moment)
        if not failure:
            _require_email_sign_in(session, request.email)
            if request.tries >= CODE_ATTEMPT_LIMIT:
                raise CodeTooMany("too many code attempts")
            request.tries += 1
            if code_hash != request.code_hash:
                failure = "invalid_code"
            else:
                result = sign_in(session, request.email, moment, member_limit)
                if not _consume_request(session, request.id, moment):
                    raise StoreInconsistent(
                        "login request consumption raced another writer"
                    )
                session_token, csrf_token = _issue_control_session(
                    session, result.user.id, moment
                )
                record_sign_in(session, result.user, moment, "email_code")
                return SignIn(
                    session_token=session_token,
                    csrf_token=csrf_token,
                    user_id=result.user.id,
                    return_to=request.return_to,
                    login_request_id=request_id,
                    login_request_hash=request.id,
                    result=result,
                )
        _record_proof_failure(session, request.email, moment, "email_code", failure)
    if failure == "used_proof":
        raise CodeUsed("login request already used")
    if failure == "expired_proof":
        raise CodeExpired("login request expired")
    raise CodeMismatch("incorrect code")


def sign_out(db: Database, token: str, *, all_sessions: bool = False) -> None:
    """Delete sessions and audit only while the initiating session is still live."""
    now = _now(None)
    with db.write() as session:
        identity = credentials.control_session(session, token, now)
        if identity is None:
            return
        where = (
            models.Session.user_id == identity.user.id
            if all_sessions else models.Session.id == identity.session.id
        )
        count = session.execute(delete(models.Session).where(where)).rowcount
        if count:
            scope = "all_sessions" if all_sessions else "current_session"
            record_history(
                session, identity.workspace.id, identity.user.id, "sign_out", now,
                detail="Signed out of all sessions" if all_sessions else "Signed out of this session",
                source="dashboard", outcome="completed", scope=scope, count=count,
            )


def pending_login_request(
    db: Database, request_id: str
) -> LoginRequestView | None:
    """Read a login request by its plaintext browser request ID."""
    with db.read() as session:
        request = session.scalar(
            select(models.LoginRequest).where(
                models.LoginRequest.id == credentials.hash_secret(request_id)
            )
        )
        if request is None:
            return None
        return LoginRequestView(
            id=request.id,
            email=request.email,
            return_to=request.return_to,
            oauth_request_id=request.oauth_request_id,
            tries=request.tries,
            consumed_at=request.consumed_at,
            expires_at=request.expires_at,
            created_at=request.created_at,
        )
