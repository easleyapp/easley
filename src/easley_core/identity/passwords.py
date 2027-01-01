"""Argon2id password checks, password sign-in and emailed password reset.

Password sign-in rechecks the verified hash inside the session write, so a
reset that commits while Argon2 is running prevents sign-in with the old
credential.
"""

from __future__ import annotations

import base64
import re
import logging
import secrets
import threading
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from argon2.low_level import Type, hash_secret_raw
from sqlalchemy import delete, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .. import workspace_policy
from ..audit import record_credential_revocation, record_history, record_sign_in
from ..membership import active_member_condition, is_removed
from ..store import models
from . import credentials
from .login import SignIn
from .signup import (
    IdentityError,
    InvalidEmail,
    ProofTooSoon,
    _instant,
    _issue_control_session,
    _now,
    _result,
    normalize_email,
    validate_return_to,
)

if TYPE_CHECKING:
    from ..store.database import Database

_LOG = logging.getLogger(__name__)

MIN_LENGTH = 8
MAX_BYTES = 1024

MEMORY_KIB = 19 * 1024
ITERATIONS = 2
PARALLELISM = 1
SALT_BYTES = 16
KEY_BYTES = 32

MAX_ENCODED_LEN = 1024
MIN_MEMORY_KIB = 19 * 1024
MAX_MEMORY_KIB = 256 * 1024
MIN_ITERATIONS = 2
MAX_ITERATIONS = 10
MIN_PARALLELISM = 1
MAX_PARALLELISM = 8
MIN_SALT_LEN = 16
MAX_SALT_LEN = 64
MIN_KEY_LEN = 32
MAX_KEY_LEN = 64

PASSWORD_CHECK_CONCURRENCY = 4
PASSWORD_RESET_TTL = timedelta(minutes=15)
RESET_COOLDOWN = timedelta(seconds=60)

_DUMMY_SALT = bytes(
    [0x15, 0x8A, 0x2F, 0x71, 0xC4, 0x09, 0xD3, 0x56,
     0x88, 0x1E, 0x42, 0xBB, 0x67, 0xAC, 0x30, 0xF9]
)
_UINT = re.compile(r"[0-9]+")


class PasswordLength(IdentityError):
    """The password has fewer than eight characters or exceeds 1024 UTF-8 bytes."""


class PasswordBusy(IdentityError):
    """Every bounded Argon2 slot is in use."""


class PasswordLoginFailed(IdentityError):
    """The single failure for an ineligible or incorrect password sign-in."""


class PasswordResetUnavailable(IdentityError):
    """The reset link is missing, expired, used or no longer matches its hash."""


@dataclass(frozen=True, slots=True)
class PasswordResetRequestView:
    """A validated, still-usable reset proof."""

    token_hash: str
    user_id: int
    email: str
    return_to: str
    expires_at: str
    created_at: str
    consumed_at: str | None


@dataclass(frozen=True, slots=True)
class PasswordResetDelivery:
    """The plaintext reset token an adapter puts in the email link."""

    token: str
    email: str
    return_to: str


@dataclass(frozen=True, slots=True)
class PasswordResetResult:
    """The account whose member password was replaced."""

    user_id: int
    email: str
    return_to: str


@dataclass(frozen=True, slots=True)
class _ArgonParams:
    memory: int
    iterations: int
    parallelism: int
    salt: bytes
    key: bytes


__all__ = [
    "MAX_BYTES",
    "MIN_LENGTH",
    "PASSWORD_CHECK_CONCURRENCY",
    "PASSWORD_RESET_TTL",
    "PasswordBusy",
    "PasswordLength",
    "PasswordLoginFailed",
    "PasswordResetDelivery",
    "PasswordResetRequestView",
    "PasswordResetResult",
    "PasswordResetUnavailable",
    "RESET_COOLDOWN",
    "complete_password_reset",
    "dummy_verify",
    "hash_password",
    "parse_encoded",
    "password_check_slot",
    "password_reset_request",
    "revoke_member_credentials",
    "sign_in_with_admin_password",
    "sign_in_with_member_password",
    "start_password_reset",
    "verify_password",
]

_SLOTS = threading.BoundedSemaphore(PASSWORD_CHECK_CONCURRENCY)


@contextmanager
def password_check_slot() -> Iterator[None]:
    """Take one non-blocking Argon2 slot or raise PasswordBusy."""
    if not _SLOTS.acquire(blocking=False):
        raise PasswordBusy("password verification busy")
    try:
        yield
    finally:
        _SLOTS.release()


def _encode_raw(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii").rstrip("=")


def _decode_raw(value: str) -> bytes | None:
    if "=" in value:
        return None
    padding = "=" * (-len(value) % 4)
    try:
        return base64.b64decode(value + padding, validate=True)
    except (ValueError, TypeError):
        return None


def _parse_uint(value: str, minimum: int, maximum: int) -> int | None:
    if _UINT.fullmatch(value) is None:
        return None
    number = int(value)
    if number < minimum or number > maximum or number > 0xFFFFFFFF:
        return None
    return number


def parse_encoded(encoded: str) -> _ArgonParams | None:
    """Parse a stored Argon2id PHC string within allocation bounds."""
    if not encoded or len(encoded) > MAX_ENCODED_LEN:
        return None
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != "" or parts[1] != "argon2id":
        return None
    if parts[2] != "v=19":
        return None
    memory = iterations = parallelism = None
    for field in parts[3].split(","):
        if field.startswith("m="):
            if memory is not None:
                return None
            memory = _parse_uint(field[2:], MIN_MEMORY_KIB, MAX_MEMORY_KIB)
            if memory is None:
                return None
        elif field.startswith("t="):
            if iterations is not None:
                return None
            iterations = _parse_uint(field[2:], MIN_ITERATIONS, MAX_ITERATIONS)
            if iterations is None:
                return None
        elif field.startswith("p="):
            if parallelism is not None:
                return None
            parallelism = _parse_uint(field[2:], MIN_PARALLELISM, MAX_PARALLELISM)
            if parallelism is None:
                return None
        else:
            return None
    if memory is None or iterations is None or parallelism is None:
        return None
    salt = _decode_raw(parts[4])
    if salt is None or not MIN_SALT_LEN <= len(salt) <= MAX_SALT_LEN:
        return None
    key = _decode_raw(parts[5])
    if key is None or not MIN_KEY_LEN <= len(key) <= MAX_KEY_LEN:
        return None
    return _ArgonParams(memory, iterations, parallelism, salt, key)


def hash_password(plain: str) -> str:
    """Validate the length policy and return a random-salted Argon2id hash."""
    if len(plain) < MIN_LENGTH or len(plain.encode("utf-8")) > MAX_BYTES:
        raise PasswordLength(
            "password must be at least 8 characters and at most 1024 bytes"
        )
    salt = secrets.token_bytes(SALT_BYTES)
    key = hash_secret_raw(
        plain.encode("utf-8"),
        salt,
        time_cost=ITERATIONS,
        memory_cost=MEMORY_KIB,
        parallelism=PARALLELISM,
        hash_len=KEY_BYTES,
        type=Type.ID,
    )
    return (
        f"$argon2id$v=19$m={MEMORY_KIB},t={ITERATIONS},p={PARALLELISM}"
        f"${_encode_raw(salt)}${_encode_raw(key)}"
    )


def verify_password(encoded: str, plain: str) -> bool:
    """Verify a stored Argon2id PHC hash, failing closed on a malformed value."""
    params = parse_encoded(encoded)
    if params is None:
        dummy_verify(plain)
        return False
    try:
        key = hash_secret_raw(
            plain.encode("utf-8"),
            params.salt,
            time_cost=params.iterations,
            memory_cost=params.memory,
            parallelism=params.parallelism,
            hash_len=len(params.key),
            type=Type.ID,
        )
    except (MemoryError, OverflowError, ValueError):
        return False
    return secrets.compare_digest(key, params.key)


def dummy_verify(plain: str) -> None:
    """Spend one production-cost derivation for a missing credential."""
    hash_secret_raw(
        plain.encode("utf-8"),
        _DUMMY_SALT,
        time_cost=ITERATIONS,
        memory_cost=MEMORY_KIB,
        parallelism=PARALLELISM,
        hash_len=KEY_BYTES,
        type=Type.ID,
    )


def _admin_allowed(
    is_admin: Callable[[str], bool] | Collection[str], email: str
) -> bool:
    if callable(is_admin):
        return bool(is_admin(email))
    return email in is_admin


def _admin_credential(session: Session, email: str) -> tuple[int, str] | None:
    return session.execute(
        select(models.User.id, models.AdminPassword.password_hash)
        .join(models.AdminPassword, models.AdminPassword.user_id == models.User.id)
        .where(
            models.User.email == email,
            active_member_condition(models.User.id),
        )
    ).one_or_none()


def _member_credential(session: Session, email: str) -> tuple[int, str] | None:
    return session.execute(
        select(models.User.id, models.MemberPassword.password_hash)
        .join(models.MemberPassword, models.MemberPassword.user_id == models.User.id)
        .where(
            models.User.email == email,
            active_member_condition(models.User.id),
        )
    ).one_or_none()


def _same_hash(left: str, right: str) -> bool:
    return secrets.compare_digest(left.encode(), right.encode())


def _record_invalid_password(
    db: Database, user_id: int, now: datetime, method: str,
) -> None:
    try:
        with db.write() as session:
            user = session.get(models.User, user_id)
            if user is not None and not is_removed(session, user_id):
                record_sign_in(session, user, now, method, reason="invalid_password")
    except SQLAlchemyError:
        _LOG.warning("Could not audit a rejected password sign-in")


def sign_in_with_admin_password(
    db: Database,
    email: str,
    plain: str,
    *,
    is_admin: Callable[[str], bool] | Collection[str],
    now: datetime | None = None,
) -> SignIn:
    """Sign in an allowlisted operator and recheck the hash while writing."""
    moment = _now(now)
    with password_check_slot():
        try:
            normalized = normalize_email(email)
        except InvalidEmail:
            dummy_verify(plain)
            raise PasswordLoginFailed("invalid password sign-in") from None
        credential = None
        if _admin_allowed(is_admin, normalized):
            with db.read() as session:
                credential = _admin_credential(session, normalized)
        if credential is None:
            dummy_verify(plain)
            raise PasswordLoginFailed("invalid password sign-in")
        encoded = credential[1]
        if not verify_password(encoded, plain):
            _record_invalid_password(db, credential[0], moment, "admin_password")
            raise PasswordLoginFailed("invalid password sign-in")
        with db.write() as session:
            row = session.execute(
                select(
                    models.User,
                    models.Workspace,
                    models.AdminPassword.password_hash,
                )
                .join(
                    models.Workspace,
                    models.Workspace.id == models.User.workspace_id,
                )
                .join(
                    models.AdminPassword,
                    models.AdminPassword.user_id == models.User.id,
                )
                .where(models.User.email == normalized)
            ).one_or_none()
            if row is None or not _same_hash(row[2], encoded):
                raise PasswordLoginFailed("invalid password sign-in")
            user, workspace, _ = row
            if is_removed(session, user.id):
                raise PasswordLoginFailed("invalid password sign-in")
            session_token, csrf_token = _issue_control_session(
                session, user.id, moment
            )
            record_sign_in(session, user, moment, "admin_password")
            return SignIn(
                session_token=session_token,
                csrf_token=csrf_token,
                user_id=user.id,
                return_to="",
                login_request_id="",
                login_request_hash="",
                result=_result(
                    user, workspace, created_workspace=False, created_user=False
                ),
            )


def sign_in_with_member_password(
    db: Database,
    email: str,
    plain: str,
    return_to: str = "",
    *,
    now: datetime | None = None,
) -> SignIn:
    """Sign in an invited member whose account uses a password."""
    target = validate_return_to(return_to)
    moment = _now(now)
    with password_check_slot():
        try:
            normalized = normalize_email(email)
        except InvalidEmail:
            dummy_verify("")
            raise PasswordLoginFailed("invalid password sign-in") from None
        if len(plain.encode("utf-8")) > MAX_BYTES:
            dummy_verify("")
            raise PasswordLoginFailed("invalid password sign-in")
        with db.read() as session:
            credential = _member_credential(session, normalized)
        if credential is None:
            dummy_verify(plain)
            raise PasswordLoginFailed("invalid password sign-in")
        encoded = credential[1]
        if not verify_password(encoded, plain):
            _record_invalid_password(db, credential[0], moment, "member_password")
            raise PasswordLoginFailed("invalid password sign-in")
        with db.write() as session:
            row = session.execute(
                select(
                    models.User,
                    models.Workspace,
                    models.MemberPassword.password_hash,
                )
                .join(
                    models.Workspace,
                    models.Workspace.id == models.User.workspace_id,
                )
                .join(
                    models.MemberPassword,
                    models.MemberPassword.user_id == models.User.id,
                )
                .where(models.User.email == normalized)
            ).one_or_none()
            if row is None or not _same_hash(row[2], encoded):
                raise PasswordLoginFailed("invalid password sign-in")
            user, workspace, _ = row
            if is_removed(session, user.id):
                raise PasswordLoginFailed("invalid password sign-in")
            if workspace_policy.get_policy(session, workspace).scope == "operator":
                raise PasswordLoginFailed("invalid password sign-in")
            session_token, csrf_token = _issue_control_session(
                session, user.id, moment
            )
            record_sign_in(session, user, moment, "member_password")
            return SignIn(
                session_token=session_token,
                csrf_token=csrf_token,
                user_id=user.id,
                return_to=target,
                login_request_id="",
                login_request_hash="",
                result=_result(
                    user, workspace, created_workspace=False, created_user=False
                ),
            )


def _reset_proof(
    session: Session, token_hash: str, now: datetime
) -> tuple[models.PasswordResetRequest, models.User, str] | None:
    row = session.execute(
        select(
            models.PasswordResetRequest,
            models.User,
            models.MemberPassword.password_hash,
            models.PasswordResetRequest.credential_fingerprint,
        )
        .join(models.User, models.User.id == models.PasswordResetRequest.user_id)
        .join(
            models.MemberPassword,
            models.MemberPassword.user_id == models.User.id,
        )
        .where(models.PasswordResetRequest.token_hash == token_hash)
    ).one_or_none()
    if row is None:
        return None
    request, user, current, fingerprint = row
    if is_removed(session, user.id):
        return None
    if user.email != request.email:
        return None
    if request.consumed_at is not None:
        return None
    if not credentials.is_active(request.expires_at, now):
        return None
    if not _same_hash(fingerprint, credentials.hash_secret(current)):
        return None
    return request, user, current


def _reset_view(
    request: models.PasswordResetRequest,
) -> PasswordResetRequestView:
    return PasswordResetRequestView(
        token_hash=request.token_hash,
        user_id=request.user_id,
        email=request.email,
        return_to=request.return_to,
        expires_at=request.expires_at,
        created_at=request.created_at,
        consumed_at=request.consumed_at,
    )


def start_password_reset(
    db: Database,
    email: str,
    return_to: str = "",
    *,
    cooldown: timedelta = RESET_COOLDOWN,
    ttl: timedelta = PASSWORD_RESET_TTL,
    now: datetime | None = None,
) -> PasswordResetDelivery | None:
    """Create a reset proof for an existing member password and return its token."""
    normalized = normalize_email(email)
    target = validate_return_to(return_to)
    moment = _now(now)
    with db.write() as session:
        row = session.execute(
            select(models.User.id, models.MemberPassword.password_hash)
            .join(
                models.MemberPassword,
                models.MemberPassword.user_id == models.User.id,
            )
            .where(models.User.email == normalized)
        ).one_or_none()
        if row is None:
            return None
        user_id, current = row
        if is_removed(session, user_id):
            return None
        latest = session.scalar(
            select(models.PasswordResetRequest.created_at)
            .where(models.PasswordResetRequest.email == normalized)
            .order_by(models.PasswordResetRequest.created_at.desc())
            .limit(1)
        )
        latest_at = _instant(latest)
        if (
            cooldown > timedelta(0)
            and latest_at is not None
            and moment - latest_at < cooldown
        ):
            raise ProofTooSoon("email proof request cooldown is active")
        stamp = credentials.stamp(moment)
        session.execute(
            update(models.PasswordResetRequest)
            .where(
                models.PasswordResetRequest.user_id == user_id,
                models.PasswordResetRequest.consumed_at.is_(None),
            )
            .values(consumed_at=stamp)
        )
        token = credentials.new_token()
        session.add(
            models.PasswordResetRequest(
                token_hash=credentials.hash_secret(token),
                user_id=user_id,
                email=normalized,
                return_to=target,
                credential_fingerprint=credentials.hash_secret(current),
                expires_at=credentials.stamp(moment + ttl),
                created_at=stamp,
                consumed_at=None,
            )
        )
    return PasswordResetDelivery(token=token, email=normalized, return_to=target)


def password_reset_request(
    db: Database, token: str, *, now: datetime | None = None
) -> PasswordResetRequestView:
    """Resolve a live reset link without consuming it."""
    if not token:
        raise PasswordResetUnavailable("password reset link unavailable")
    moment = _now(now)
    with db.read() as session:
        proof = _reset_proof(session, credentials.hash_secret(token), moment)
        if proof is None:
            raise PasswordResetUnavailable("password reset link unavailable")
        return _reset_view(proof[0])


def revoke_member_credentials(
    session: Session, user_id: int, email: str, now: datetime
) -> list[str]:
    """Consume proofs and revoke remaining browser, grant and app credentials."""
    stamp = credentials.stamp(now)
    proofs = session.execute(
        update(models.PasswordResetRequest)
        .where(
            models.PasswordResetRequest.user_id == user_id,
            models.PasswordResetRequest.consumed_at.is_(None),
        )
        .values(consumed_at=stamp)
    ).rowcount
    for model in (models.LoginRequest, models.SignupRequest):
        proofs += session.execute(
            update(model)
            .where(model.email == email, model.consumed_at.is_(None))
            .values(consumed_at=stamp)
        ).rowcount
    proofs += session.execute(
        update(models.SignupSetup)
        .where(
            models.SignupSetup.email == email,
            models.SignupSetup.completed_at.is_(None),
            models.SignupSetup.revoked_at.is_(None),
        )
        .values(revoked_at=stamp)
    ).rowcount
    sessions, handoffs = clear_member_sessions(session, user_id)
    grants = session.execute(
        update(models.OAuthToken)
        .where(
            models.OAuthToken.user_id == user_id,
            models.OAuthToken.revoked_at.is_(None),
        )
        .values(revoked_at=stamp)
    ).rowcount
    for model in (models.OAuthCode, models.OAuthRequest):
        proofs += session.execute(delete(model).where(model.user_id == user_id)).rowcount
    keys = session.execute(
        delete(models.AppAccessKey).where(models.AppAccessKey.user_id == user_id)
    ).rowcount
    return [
        category for category, count in (
            ("proofs", proofs), ("sessions", sessions), ("handoffs", handoffs),
            ("oauth_grants", grants), ("app_keys", keys),
        ) if count
    ]


def clear_member_sessions(session: Session, user_id: int) -> tuple[int, int]:
    """Remove a member's browser sessions and app handoffs."""
    return (
        session.execute(delete(models.Session).where(models.Session.user_id == user_id)).rowcount,
        session.execute(delete(models.HandoffCode).where(models.HandoffCode.user_id == user_id)).rowcount,
    )


def complete_password_reset(
    db: Database,
    token: str,
    new_password: str,
    *,
    now: datetime | None = None,
) -> PasswordResetResult:
    """Replace one existing member password and revoke its other credentials."""
    if not token:
        raise PasswordResetUnavailable("password reset link unavailable")
    moment = _now(now)
    token_hash = credentials.hash_secret(token)
    with db.read() as session:
        if _reset_proof(session, token_hash, moment) is None:
            raise PasswordResetUnavailable("password reset link unavailable")
    with password_check_slot():
        encoded = hash_password(new_password)
        with db.write() as session:
            proof = _reset_proof(session, token_hash, moment)
            if proof is None:
                raise PasswordResetUnavailable("password reset link unavailable")
            request, user, current = proof
            updated = session.execute(
                update(models.MemberPassword)
                .where(
                    models.MemberPassword.user_id == request.user_id,
                    models.MemberPassword.password_hash == current,
                )
                .values(
                    password_hash=encoded,
                    updated_at=credentials.stamp(moment),
                )
            ).rowcount
            if updated != 1:
                raise PasswordResetUnavailable("password reset link unavailable")
            categories = revoke_member_credentials(
                session, request.user_id, request.email, moment
            )
            record_history(
                session, user.workspace_id, user.id, "member_password_reset", moment,
                detail="Member password reset", source="dashboard", outcome="completed",
            )
            record_credential_revocation(session, user, user.id, moment, "password_reset", categories)
            return PasswordResetResult(
                user_id=request.user_id,
                email=request.email,
                return_to=request.return_to,
            )
