"""Operator administrator provisioning and interactive password storage.

Bootstrap adds one or more configured operator addresses to one installation-
managed operator workspace in a single immediate transaction. Existing accounts
keep their workspace and host, and bootstrap creates no session, password or
email. Password replacement stores a hash for an existing account and revokes
only that account's browser sessions and handoff codes.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import TYPE_CHECKING

from publicsuffixlist import PublicSuffixList
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..membership import active_member_condition, is_removed
from ..store import models
from . import credentials
from .signup import (
    DEFAULT_MEMBER_LIMIT,
    HostUnavailable,
    IdentityError,
    MemberLimitReached,
    StoreInconsistent,
    WorkspaceNameUnavailable,
    _allocate_personal_host,
    _check_member_quota,
    _now,
    normalize_email,
    workspace_name_key,
)

if TYPE_CHECKING:
    from ..store.database import Database

MAX_ADMIN_HASH_LEN = 1024
"""Largest accepted encoded administrator password hash, in bytes."""

_RESERVED_HOSTS = {
    "www",
    "api",
    "app",
    "admin",
    "mcp",
    "assets",
    "static",
    "mail",
    "smtp",
    "ns1",
    "ns2",
    "health",
    "__easley",
}

_PUBLIC_SUFFIXES = PublicSuffixList()


class InvalidAdminEmail(IdentityError):
    """The configured address is not normalized or structurally valid."""


class InvalidAdminHash(IdentityError):
    """The encoded hash is empty or larger than the storage bound."""


class AdminNotFound(IdentityError):
    """The account or administrator password row does not exist."""


__all__ = [
    "AdminNotFound",
    "HostUnavailable",
    "InvalidAdminEmail",
    "InvalidAdminHash",
    "MAX_ADMIN_HASH_LEN",
    "MemberLimitReached",
    "StoreInconsistent",
    "WorkspaceNameUnavailable",
    "admin_password_by_email",
    "bootstrap_admin_with_host",
    "bootstrap_admins",
    "configured_admin_emails",
    "set_admin_password",
]


def _valid_host_label(value: str) -> bool:
    if len(value) < 1 or len(value) > 63:
        return False
    if value[0] == "-" or value[-1] == "-":
        return False
    for char in value:
        if not (
            "a" <= char <= "z"
            or "0" <= char <= "9"
            or char == "-"
        ):
            return False
    return True


def _short_workspace_label(domain: str) -> str | None:
    domain = domain.strip().lower()
    if domain == "":
        return None
    try:
        suffix = _PUBLIC_SUFFIXES.publicsuffix(domain)
    except (TypeError, ValueError):
        return None
    if not suffix or suffix == domain:
        return None
    base = domain.removesuffix("." + suffix)
    if base == "":
        return None
    label = base.replace(".", "-")
    if not _valid_host_label(label):
        return None
    return label


def _host_for_domain(domain: str, taken: set[str]) -> str:
    label = _short_workspace_label(domain)
    if label is None or label in taken or label in _RESERVED_HOSTS:
        raise HostUnavailable(
            f"no collision-free workspace host is available for {domain}"
        )
    return label


def _existing_hosts(session: Session) -> set[str]:
    hosts = set(session.scalars(select(models.Workspace.host)))
    hosts.update(
        origin
        for origin in session.scalars(
            select(models.App.origin).where(models.App.origin != "")
        )
        if origin != ""
    )
    return hosts


def _admin_email_domain(email: str) -> str:
    if (
        email == ""
        or len(email.encode("utf-8")) > 254
        or email != email.strip()
        or email != email.lower()
    ):
        raise InvalidAdminEmail(f"{email!r} is not a normalized address")
    at = email.find("@")
    if (
        at <= 0
        or at != email.rfind("@")
        or at == len(email) - 1
        or len(email[:at].encode("utf-8")) > 64
    ):
        raise InvalidAdminEmail(f"{email!r} is not a single address")
    if any(char in ' \t\r\n"<>,;:\\' for char in email[:at]):
        raise InvalidAdminEmail(f"{email!r} has an unsupported local part")
    domain = email[at + 1 :]
    if len(domain.encode("utf-8")) > 253 or "." not in domain:
        raise InvalidAdminEmail(f"{email!r} has an invalid domain")
    for label in domain.split("."):
        if not _valid_host_label(label):
            raise InvalidAdminEmail(f"{email!r} has an invalid domain")
    return domain


def configured_admin_emails(emails: Iterable[str]) -> tuple[str, ...]:
    """Normalize and validate all operator addresses before opening the store."""
    normalized = tuple(dict.fromkeys(normalize_email(email) for email in emails))
    for email in normalized:
        _admin_email_domain(email)
    return normalized


def _operator_workspace(session: Session) -> models.Workspace | None:
    policy = session.scalar(
        select(models.WorkspacePolicy).where(
            models.WorkspacePolicy.scope == "operator"
        )
    )
    if policy is None:
        return None
    workspace = session.get(models.Workspace, policy.workspace_id)
    if workspace is None:
        raise StoreInconsistent("operator workspace is missing")
    return workspace


def _new_operator_name(session: Session) -> tuple[str, str]:
    for index in range(1, 1000):
        name = "Easley operators" if index == 1 else f"Easley operators {index}"
        key = workspace_name_key(name)
        taken = session.scalar(
            select(models.Workspace.id)
            .where(models.Workspace.name_key == key)
            .limit(1)
        )
        if taken is None:
            return name, key
    raise WorkspaceNameUnavailable("no operator workspace name is available")


def _ensure_operator_workspace(session: Session, host: str, now: datetime) -> models.Workspace:
    workspace = _operator_workspace(session)
    if workspace is not None:
        if host != "" and host != workspace.host:
            raise HostUnavailable(
                f"operator workspace already uses host {workspace.host!r}"
            )
        return workspace
    taken = _existing_hosts(session)
    if host == "":
        host = _allocate_personal_host(session)
    elif host in taken:
        raise HostUnavailable(f"host {host!r} is already allocated")
    name, key = _new_operator_name(session)
    workspace = models.Workspace(
        kind="personal",
        domain=None,
        name=name,
        owner_email="",
        host=host,
        plan="free",
        created_at=credentials.stamp(now),
        name_key=key,
        app_limit=None,
        member_limit=None,
        limits_revision=0,
    )
    session.add(workspace)
    session.flush()
    session.add(
        models.WorkspacePolicy(
            workspace_id=workspace.id,
            scope="operator",
            join_mode="email",
            admitted_domain=None,
            custom_domains_enabled=0,
            revision=0,
        )
    )
    session.flush()
    return workspace


def _ensure_admin_workspace_and_user(
    session: Session,
    email: str,
    host: str,
    now: datetime,
    member_limit: int,
) -> None:
    host = host.strip()
    if host != "" and (not _valid_host_label(host) or host in _RESERVED_HOSTS):
        raise HostUnavailable(f"{host!r} is not an available host")

    user = session.scalar(select(models.User).where(models.User.email == email))
    if user is not None:
        if is_removed(session, user.id):
            raise StoreInconsistent("configured administrator account was removed")
        workspace = session.get(models.Workspace, user.workspace_id)
        if workspace is None:
            raise StoreInconsistent("account workspace is missing")
        if host != "" and host != workspace.host:
            raise HostUnavailable(
                f"workspace for {email} already uses host {workspace.host!r}"
            )
        return

    workspace = _ensure_operator_workspace(session, host, now)
    _check_member_quota(session, workspace, email, now, member_limit)
    session.add(
        models.User(
            email=email,
            workspace_id=workspace.id,
            created_at=credentials.stamp(now),
        )
    )
    session.flush()


def bootstrap_admins(
    db: Database,
    emails: Iterable[str],
    *,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
    now: datetime | None = None,
) -> None:
    """Provision every configured operator in one transaction."""
    pending: list[str] = []
    seen: set[str] = set()
    for email in emails:
        _admin_email_domain(email)
        if email in seen:
            continue
        seen.add(email)
        pending.append(email)
    if not pending:
        return
    moment = _now(now)
    with db.write() as session:
        for email in pending:
            _ensure_admin_workspace_and_user(
                session, email, "", moment, member_limit
            )


def bootstrap_admin_with_host(
    db: Database,
    email: str,
    host: str = "",
    *,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
    now: datetime | None = None,
) -> None:
    """Provision one operator, choosing a new workspace's host when supplied."""
    _admin_email_domain(email)
    host = host.strip()
    if host != "" and (not _valid_host_label(host) or host in _RESERVED_HOSTS):
        raise HostUnavailable(f"{host!r} is not an available host")
    moment = _now(now)
    with db.write() as session:
        _ensure_admin_workspace_and_user(
            session, email, host, moment, member_limit
        )


def admin_password_by_email(db: Database, email: str) -> str:
    """Return the stored encoded hash or raise ``AdminNotFound``."""
    with db.read() as session:
        encoded = session.scalar(
            select(models.AdminPassword.password_hash)
            .join(
                models.User,
                models.User.id == models.AdminPassword.user_id,
            )
            .where(
                models.User.email == email,
                active_member_condition(models.User.id),
            )
        )
        if encoded is None:
            raise AdminNotFound("administrator password not found")
        return encoded


def set_admin_password(
    db: Database,
    email: str,
    encoded: str,
    *,
    now: datetime | None = None,
) -> None:
    """Store a hash for an existing account and revoke its browser credentials."""
    if encoded == "" or len(encoded.encode("utf-8")) > MAX_ADMIN_HASH_LEN:
        raise InvalidAdminHash("invalid administrator password hash")
    moment = _now(now)
    with db.write() as session:
        user_id = session.scalar(
            select(models.User.id).where(
                models.User.email == email,
                active_member_condition(models.User.id),
            )
        )
        if user_id is None:
            raise AdminNotFound("account not found")
        password = session.get(models.AdminPassword, user_id)
        if password is None:
            session.add(
                models.AdminPassword(
                    user_id=user_id,
                    password_hash=encoded,
                    updated_at=credentials.stamp(moment),
                )
            )
        else:
            password.password_hash = encoded
            password.updated_at = credentials.stamp(moment)
        session.execute(
            delete(models.Session).where(models.Session.user_id == user_id)
        )
        session.execute(
            delete(models.HandoffCode).where(models.HandoffCode.user_id == user_id)
        )
