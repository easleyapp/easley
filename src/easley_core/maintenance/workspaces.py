"""Operator workspace administration reads and writes.

The functions here keep HTTP and browser handling separate from this storage
layer: they return plain records, never render pages, and perform no
authorization beyond the control-session recheck inside a limit write. The
admin routes verify the operator allowlist before calling any of them.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select

from .. import workspace_policy as policy_service
from ..apps import catalog
from ..audit import record_history
from ..membership import active_member_condition
from ..gateway import serving_decision
from ..identity.admin import (
    _RESERVED_HOSTS,
    _admin_email_domain,
    _existing_hosts,
    _valid_host_label,
)
from ..identity.credentials import is_active, stamp
from ..identity.signup import (
    HostUnavailable,
    MembershipConflict,
    _allocate_personal_host,
    _claim_workspace_name,
    _now,
    invite_is_live,
    validate_workspace_name,
    workspace_name_key,
)
from ..store import models
from ..store.database import Database
from ..workspace_policy import PolicyError

PAGE_SIZE = 50

_ACTIVE_APP_STATES = frozenset(
    {catalog.STATE_STARTING, catalog.STATE_STOPPING, catalog.STATE_DELETING}
)


class AdminNotFound(LookupError):
    """A workspace or related row does not exist."""


class InvalidPersonalName(ValueError):
    """A personal workspace approval name is empty or too long."""


class InvalidWorkspaceLimits(ValueError):
    """A negative limit override was supplied."""


class WorkspaceLimitsChanged(RuntimeError):
    """The workspace limits revision no longer matches the submitted value."""


@dataclass(frozen=True, slots=True)
class AdminWorkspaceRow:
    """One workspace summary for the admin index."""

    id: int
    name: str
    kind: str
    owner_email: str
    created_at: datetime
    running_apps: int = 0


@dataclass(frozen=True, slots=True)
class WorkspaceAppRow:
    """Read-only app metadata for one workspace page."""

    id: str
    name: str
    public: bool
    active: bool
    status: str
    public_url: str
    creator_email: str
    created_at: datetime
    updated_by_email: str = ""
    updated_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class WorkspaceMemberRow:
    """A joined member or an unexpired pending invitation."""

    email: str
    pending: bool
    created_at: datetime
    expires_at: datetime | None = None
    user_id: int = 0


@dataclass(frozen=True, slots=True)
class WorkspaceLimitSettings:
    """Saved overrides, installation defaults and the revision to check."""

    apps: int
    members: int
    revision: int
    default_apps: int
    default_members: int


@dataclass(frozen=True, slots=True)
class AdmissionRow:
    """A recorded personal workspace approval."""

    email: str
    name: str
    actor_user_id: int
    actor_email: str
    activated_workspace_id: int
    created_at: datetime


def parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _moment(value: str | None) -> datetime:
    parsed = parse_timestamp(value)
    return parsed if parsed is not None else datetime.min.replace(tzinfo=UTC)


def display_name(workspace: models.Workspace) -> str:
    """Return the stored display name, falling back to the domain."""
    name = (workspace.name or "").strip()
    return name or (workspace.domain or "")


def workspace_by_id(db: Database, workspace_id: int) -> models.Workspace:
    """Load one customer workspace or raise :class:`AdminNotFound`."""
    with db.read() as session:
        row = session.get(models.Workspace, workspace_id)
        if row is None:
            raise AdminNotFound("workspace not found")
        policy = session.get(models.WorkspacePolicy, workspace_id)
        if policy is not None and policy.scope == "operator":
            raise AdminNotFound("workspace not found")
        return row


def list_admin_workspaces(db: Database) -> list[AdminWorkspaceRow]:
    """Return every customer workspace newest first with its serving app count."""
    with db.read() as session:
        workspaces = list(
            session.scalars(select(models.Workspace).order_by(models.Workspace.id))
        )
        apps = list(
            session.scalars(
                select(models.App).where(models.App.deleted_at.is_(None))
            )
        )
        operator_ids = set(
            session.scalars(
                select(models.WorkspacePolicy.workspace_id).where(
                    models.WorkspacePolicy.scope == "operator"
                )
            )
        )
    running: dict[int, int] = {}
    for app in apps:
        if serving_decision(app).available:
            running[app.workspace_id] = running.get(app.workspace_id, 0) + 1
    result: list[AdminWorkspaceRow] = []
    for workspace in reversed(workspaces):
        if workspace.id in operator_ids:
            continue
        result.append(
            AdminWorkspaceRow(
                id=workspace.id,
                name=display_name(workspace),
                kind=workspace.kind,
                owner_email=workspace.owner_email,
                created_at=_moment(workspace.created_at),
                running_apps=running.get(workspace.id, 0),
            )
        )
    return result


def workspace_limits(
    db: Database,
    workspace_id: int,
    *,
    default_apps: int,
    default_members: int,
) -> WorkspaceLimitSettings:
    """Read the saved overrides and their revision."""
    with db.read() as session:
        workspace = session.get(models.Workspace, workspace_id)
        if workspace is None:
            raise AdminNotFound("workspace not found")
        return WorkspaceLimitSettings(
            apps=workspace.app_limit or 0,
            members=workspace.member_limit or 0,
            revision=workspace.limits_revision,
            default_apps=default_apps,
            default_members=default_members,
        )


def set_workspace_limits(
    db: Database,
    workspace_id: int,
    revision: int,
    *,
    app_limit: int,
    member_limit: int,
    actor_id: int,
    session_id: str,
    now: datetime | None = None,
) -> None:
    """Replace overrides after rechecking the operator's control session.

    A stale revision raises :class:`WorkspaceLimitsChanged`; a missing workspace
    or session raises :class:`AdminNotFound`. Passing zero clears an override.
    """
    if revision < 0 or app_limit < 0 or member_limit < 0:
        raise InvalidWorkspaceLimits("workspace limits cannot be negative")
    moment = _now(now)
    with db.write() as session:
        control = session.get(models.Session, session_id)
        if (
            control is None
            or control.user_id != actor_id
            or control.kind != "app"
            or control.host != ""
            or not is_active(control.expires_at, moment)
        ):
            raise AdminNotFound("operator session not found")
        workspace = session.get(models.Workspace, workspace_id)
        if workspace is None:
            raise AdminNotFound("workspace not found")
        if workspace.limits_revision != revision:
            raise WorkspaceLimitsChanged("workspace limits changed")
        before = {"app_limit": workspace.app_limit, "member_limit": workspace.member_limit}
        _save_workspace_limits(workspace, app_limit, member_limit)
        if workspace.limits_revision != revision:
            record_history(
                session, workspace_id, actor_id, "limits_changed", moment,
                detail=f"Apps: {app_limit or 'default'}; members: {member_limit or 'default'}",
                source="dashboard", before=before,
                after={"app_limit": workspace.app_limit, "member_limit": workspace.member_limit},
            )


def adjust_workspace_limits(
    db: Database, workspace_id: int, *, app_limit: int | None, member_limit: int | None,
) -> tuple[int, int]:
    """Apply the supplied operator CLI overrides, preserving omitted values."""
    if any(limit is not None and limit < 0 for limit in (app_limit, member_limit)):
        raise InvalidWorkspaceLimits("workspace limits cannot be negative")
    with db.write() as session:
        workspace = session.get(models.Workspace, workspace_id)
        if workspace is None:
            raise AdminNotFound("workspace not found")
        apps = (workspace.app_limit or 0) if app_limit is None else app_limit
        members = (workspace.member_limit or 0) if member_limit is None else member_limit
        _save_workspace_limits(workspace, apps, members)
        return apps, members


def _save_workspace_limits(workspace: models.Workspace, apps: int, members: int) -> None:
    if (workspace.app_limit or 0) == apps and (workspace.member_limit or 0) == members:
        return
    workspace.app_limit = apps or None
    workspace.member_limit = members or None
    workspace.limits_revision += 1


def create_managed_workspace(
    db: Database,
    actor_id: int,
    name: str,
    *,
    join_mode: str = "email",
    admitted_domain: str | None = None,
    custom_domains_enabled: bool = True,
    host: str = "",
    session_id: str | None = None,
    now: datetime | None = None,
) -> models.Workspace:
    """Create one admin-managed workspace and its initial access policy.

    Creates no member or owner. ``join_mode`` and ``admitted_domain`` are
    validated against the installation's effective domain claims.
    """
    workspace_name = validate_workspace_name(name)
    mode, domain = policy_service.normalize_access(join_mode, admitted_domain)
    host = host.strip()
    if host and (not _valid_host_label(host) or host in _RESERVED_HOSTS):
        raise HostUnavailable("workspace host is unavailable")
    explicit_now = now is not None
    moment = _now(now)
    with db.write() as session:
        moment = moment if explicit_now else _now(None)
        policy_service.require_operator(session, actor_id, session_id, moment)
        if domain is not None:
            claimed = policy_service.workspace_for_domain(session, domain)
            if claimed is not None:
                raise PolicyError("That work email domain is already admitted.")
        _claim_workspace_name(session, workspace_name.key)
        taken = _existing_hosts(session)
        if not host:
            host = _allocate_personal_host(session)
        elif host in taken:
            raise HostUnavailable("workspace host is unavailable")
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name=workspace_name.display,
            owner_email="",
            host=host,
            plan="free",
            created_at=stamp(moment),
            name_key=workspace_name.key,
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        session.add(
            models.WorkspacePolicy(
                workspace_id=workspace.id,
                scope="managed",
                join_mode=mode,
                admitted_domain=domain,
                custom_domains_enabled=int(bool(custom_domains_enabled)),
                revision=0,
            )
        )
        detail = (
            f"join_mode={mode}; domain={domain or ''}; "
            f"custom_domains={'enabled' if custom_domains_enabled else 'disabled'}"
        )
        record_history(
            session, workspace.id, actor_id, "workspace_created", moment, detail=detail,
            source="dashboard", after={
                "join_mode": mode, "admitted_domain": domain,
                "custom_domains_enabled": custom_domains_enabled,
            },
        )
        session.flush()
        return workspace


def _admission_row(row: models.PersonalWorkspaceAdmission) -> AdmissionRow:
    return AdmissionRow(
        email=row.email,
        name=row.name,
        actor_user_id=row.actor_user_id,
        actor_email=row.actor_email,
        activated_workspace_id=row.activated_workspace_id or 0,
        created_at=_moment(row.created_at),
    )


def admit_personal_workspace(
    db: Database,
    actor_id: int,
    email: str,
    name: str,
    *,
    now: datetime | None = None,
) -> tuple[AdmissionRow, bool]:
    """Record one exact-email personal workspace approval.

    Returns ``(admission, created)``. An unactivated approval may be resubmitted
    to correct its name while preserving the original operator attribution.
    """
    _admin_email_domain(email)
    name = name.strip()
    if not name or len(name.encode("utf-8")) > 200:
        raise InvalidPersonalName("invalid personal workspace name")
    moment = _now(now)
    with db.write() as session:
        actor = session.get(models.User, actor_id)
        if actor is None:
            raise AdminNotFound("admitting operator not found")
        existing = session.scalar(
            select(models.PersonalWorkspaceAdmission).where(
                models.PersonalWorkspaceAdmission.email == email
            )
        )
        if existing is not None:
            if existing.activated_workspace_id or existing.name == name:
                return _admission_row(existing), False
            if session.scalar(
                select(models.User.id).where(models.User.email == email).limit(1)
            ):
                raise MembershipConflict("address already belongs to a workspace")
            _claim_workspace_name(session, workspace_name_key(name))
            existing.name = name
            return _admission_row(existing), False
        if session.scalar(
            select(models.User.id).where(models.User.email == email).limit(1)
        ):
            raise MembershipConflict("address already belongs to a workspace")
        key = workspace_name_key(name)
        _claim_workspace_name(session, key)
        row = models.PersonalWorkspaceAdmission(
            email=email,
            name=name,
            actor_user_id=actor.id,
            actor_email=actor.email,
            activated_workspace_id=None,
            created_at=stamp(moment),
        )
        session.add(row)
        return _admission_row(row), True


def _app_status(app: models.App, decision) -> str:
    if app.state == catalog.STATE_STARTING:
        return "Starting…"
    if app.state == catalog.STATE_STOPPING:
        return "Stopping…"
    if app.state == catalog.STATE_DELETING:
        return "Deleting…"
    if app.state in _ACTIVE_APP_STATES:
        return "Working…"
    if app.state == catalog.STATE_FAILED and app.desired == catalog.DESIRED_DELETED:
        return "Delete failed"
    if app.state == catalog.STATE_FAILED:
        return "Action failed"
    if app.desired == catalog.DESIRED_STOPPED or app.state == catalog.STATE_STOPPED:
        return "Stopped"
    if decision.available:
        return "Live"
    if app.current_version == 0:
        return "Awaiting deployment"
    if decision.outcome == "pending":
        return "Building…"
    if decision.outcome == "failed":
        return "Deployment failed"
    return "Unavailable"


def workspace_apps(
    db: Database,
    workspace_id: int,
    after: str,
    *,
    native_url,
    page_size: int = PAGE_SIZE,
) -> tuple[list[WorkspaceAppRow], str]:
    """Return one keyset page of live workspace apps and the next cursor."""
    with db.read() as session:
        rows = session.execute(
            select(models.App, models.User.email)
            .join(models.User, models.User.id == models.App.creator_id)
            .where(
                models.App.workspace_id == workspace_id,
                models.App.deleted_at.is_(None),
                models.App.id > after,
            )
            .order_by(models.App.id)
            .limit(page_size + 1)
        ).all()
        more = len(rows) > page_size
        if more:
            rows = rows[:page_size]
        next_after = rows[-1][0].id if more and rows else ""
        result: list[WorkspaceAppRow] = []
        for app, creator_email in rows:
            decision = serving_decision(app)
            updated_by = ""
            updated_at: datetime | None = None
            if app.current_version > 0:
                revision = session.get(
                    models.AppRevision, (app.id, app.current_version)
                )
                if revision is None:
                    raise AdminNotFound("current app revision not found")
                author = session.get(models.User, revision.author_id)
                if author is None:
                    raise AdminNotFound("app revision author not found")
                updated_by = author.email
                updated_at = parse_timestamp(revision.created_at)
            result.append(
                WorkspaceAppRow(
                    id=app.id,
                    name=app.name,
                    public=bool(app.public),
                    active=decision.available,
                    status=_app_status(app, decision),
                    public_url=native_url(app.origin) if app.public else "",
                    creator_email=creator_email,
                    created_at=_moment(app.created_at),
                    updated_by_email=updated_by,
                    updated_at=updated_at,
                )
            )
    return result, next_after


def workspace_members(
    db: Database,
    workspace_id: int,
    after: str,
    *,
    now: datetime | None = None,
    page_size: int = PAGE_SIZE,
) -> tuple[list[WorkspaceMemberRow], str]:
    """Return one email-ordered page of members and live invitations."""
    moment = _now(now)
    with db.read() as session:
        workspace = session.get(models.Workspace, workspace_id)
        if workspace is None:
            raise AdminNotFound("workspace not found")
        joined = list(
            session.execute(
                select(models.User.email, models.User.created_at, models.User.id).where(
                    models.User.workspace_id == workspace_id,
                    models.User.email > after,
                    active_member_condition(models.User.id),
                )
            ).all()
        )
        existing = set(session.scalars(select(models.User.email)))
        policy = policy_service.get_policy(session, workspace)
        invites: list[tuple[str, str, str | None]] = []
        for invite in session.scalars(
            select(models.BetaInvite).where(
                models.BetaInvite.workspace_id == workspace_id,
                models.BetaInvite.consumed_at.is_(None),
            )
        ):
            if not invite.email:
                continue
            if invite.email in existing:
                continue
            if not invite_is_live(session, invite, workspace, moment, policy=policy):
                continue
            if invite.email <= after:
                continue
            invites.append((invite.email, invite.created_at, invite.expires_at))
        rows = [
            WorkspaceMemberRow(
                email=email,
                pending=False,
                created_at=_moment(created),
                expires_at=None,
                user_id=user_id,
            )
            for email, created, user_id in joined
        ]
        rows.extend(
            WorkspaceMemberRow(
                email=email,
                pending=True,
                created_at=_moment(created),
                expires_at=parse_timestamp(expires),
            )
            for email, created, expires in invites
        )
    rows.sort(key=lambda row: row.email)
    more = len(rows) > page_size
    if more:
        rows = rows[:page_size]
    next_member = rows[-1].email if more and rows else ""
    return rows, next_member


__all__ = [
    "AdminNotFound",
    "AdminWorkspaceRow",
    "AdmissionRow",
    "InvalidPersonalName",
    "InvalidWorkspaceLimits",
    "PAGE_SIZE",
    "WorkspaceAppRow",
    "WorkspaceLimitSettings",
    "WorkspaceLimitsChanged",
    "WorkspaceMemberRow",
    "create_managed_workspace",
    "admit_personal_workspace",
    "display_name",
    "list_admin_workspaces",
    "parse_timestamp",
    "set_workspace_limits",
    "workspace_apps",
    "workspace_by_id",
    "workspace_limits",
    "workspace_members",
]
