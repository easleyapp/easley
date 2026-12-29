"""Recheck workspace membership and app-origin authority inside a transaction."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from ..identity.credentials import is_active
from ..membership import active_member_condition
from ..store.models import App
from ..store.models import CustomDomain as CustomDomainRow
from ..store.models import CustomDomainGroup, CustomDomainSession
from ..store.models import Session as SessionRow
from ..store.models import User
from .errors import NotFound
from .models import (
    CustomDomainBinding,
    WorkspaceAppSession,
    parse_timestamp,
)

APP_DESIRED_RUNNING = "running"
APP_STATE_RUNNING = "running"
APP_DESIRED_DELETED = "deleted"
CUSTOM_DOMAIN_SERVING_EVIDENCE_TTL = timedelta(hours=24)
CUSTOM_DOMAIN_ROLE_PRIMARY = "primary"
CUSTOM_DOMAIN_ROLE_WWW = "www"
CUSTOM_DOMAIN_INTENT_CONNECT = "connect"
FAIL_CLOSED_OUTCOMES = frozenset({"mismatch", "unknown", "unavailable"})


def check_workspace_record_member(
    session: Session, workspace_id: int, actor_id: int
) -> None:
    """Require the actor to be a current member of the workspace."""

    actual = session.scalar(
        select(User.workspace_id).where(User.id == actor_id, active_member_condition(User.id))
    )
    if actual is None or actual != workspace_id:
        raise NotFound


def require_workspace_record_access(
    session: Session,
    workspace_id: int,
    actor_id: int,
    scope: WorkspaceAppSession | None,
) -> None:
    """Require a current member and, for app-origin calls, live app authority.

    The check runs on the transaction that reads or writes the records. A
    visibility, lifecycle, control-revision or session change committed first
    therefore refuses the operation.
    """

    check_workspace_record_member(session, workspace_id, actor_id)
    if scope is None:
        return
    if not scope.session_id or not scope.host:
        raise NotFound
    app = session.scalars(
        select(App).where(App.id == scope.app_id, App.workspace_id == workspace_id)
    ).one_or_none()
    if app is None:
        raise NotFound
    if (
        bool(app.public)
        or app.deleted_at is not None
        or app.desired != APP_DESIRED_RUNNING
        or app.state != APP_STATE_RUNNING
        or app.control_revision != scope.control_revision
        or app.runtime_outcome in FAIL_CLOSED_OUTCOMES
        or app.active_version <= 0
        or app.active_version > app.current_version
        or not app.active_digest
        or app.port <= 0
    ):
        raise NotFound
    now = scope.current_time()
    if scope.custom_binding is not None:
        _require_custom_domain_session(session, scope, workspace_id, actor_id, now)
        return
    if scope.host != app.origin:
        raise NotFound
    expires = session.scalar(
        select(SessionRow.expires_at).where(
            SessionRow.id == scope.session_id,
            SessionRow.user_id == actor_id,
            SessionRow.kind == "site",
            SessionRow.host == scope.host,
            ~exists().where(CustomDomainSession.session_id == SessionRow.id),
        )
    )
    if expires is None or not is_active(expires, now):
        raise NotFound


def _require_custom_domain_session(
    session: Session,
    scope: WorkspaceAppSession,
    workspace_id: int,
    actor_id: int,
    now,
) -> None:
    expected = scope.custom_binding
    if expected is None:
        raise NotFound
    domain = session.scalars(
        select(CustomDomainRow).where(
            CustomDomainRow.id == expected.binding_id,
            CustomDomainRow.hostname == scope.host,
            CustomDomainRow.verified_at.is_not(None),
        )
    ).one_or_none()
    if domain is None:
        raise NotFound
    binding = _custom_domain_binding(session, domain, now)
    if (
        binding is None
        or not binding.serving
        or binding.redirect_to
        or binding.app_id != scope.app_id
        or binding.workspace_id != workspace_id
        or binding.generation != expected.generation
        or binding.group_id != expected.group_id
    ):
        raise NotFound
    expires = session.scalar(
        select(SessionRow.expires_at)
        .join(CustomDomainSession, CustomDomainSession.session_id == SessionRow.id)
        .where(
            SessionRow.id == scope.session_id,
            SessionRow.user_id == actor_id,
            SessionRow.kind == "site",
            SessionRow.host == scope.host,
            CustomDomainSession.workspace_id == workspace_id,
            CustomDomainSession.domain_id == binding.binding_id,
            CustomDomainSession.group_id == binding.group_id,
            CustomDomainSession.hostname == scope.host,
            CustomDomainSession.app_id == scope.app_id,
            CustomDomainSession.generation == binding.generation,
        )
    )
    if expires is None or not is_active(expires, now):
        raise NotFound


def _custom_domain_binding(
    session: Session, domain: CustomDomainRow, now
) -> CustomDomainBinding | None:
    group = session.get(CustomDomainGroup, domain.group_id)
    if group is None:
        return None
    hosts = session.scalars(
        select(CustomDomainRow).where(CustomDomainRow.group_id == group.id)
    ).all()
    redirect_to = ""
    if domain.role == CUSTOM_DOMAIN_ROLE_WWW:
        primary = next(
            (host for host in hosts if host.role == CUSTOM_DOMAIN_ROLE_PRIMARY), None
        )
        if primary is not None:
            redirect_to = primary.hostname
    app_exists = False
    app_runnable = False
    if group.app_id:
        app = session.scalars(
            select(App).where(
                App.id == group.app_id, App.workspace_id == group.workspace_id
            )
        ).one_or_none()
        if app is not None:
            app_exists = app.deleted_at is None and app.desired != APP_DESIRED_DELETED
            app_runnable = (
                app_exists
                and app.desired == APP_DESIRED_RUNNING
                and app.state == APP_STATE_RUNNING
            )
    evidence_at = parse_timestamp(domain.serving_evidence_at)
    fresh_evidence = (
        evidence_at is not None
        and evidence_at <= now
        and evidence_at + CUSTOM_DOMAIN_SERVING_EVIDENCE_TTL > now
        and domain.serving_evidence_generation == group.generation
    )
    connected = (
        domain.verified_at is not None
        and group.verified_at is not None
        and group.removed_at is None
        and group.intent == CUSTOM_DOMAIN_INTENT_CONNECT
        and bool(group.app_id)
        and app_exists
        and fresh_evidence
    )
    return CustomDomainBinding(
        binding_id=domain.id,
        group_id=group.id,
        hostname=domain.hostname,
        app_id=group.app_id or "",
        workspace_id=domain.workspace_id,
        generation=group.generation,
        serving=connected and app_runnable,
        redirect_to=redirect_to,
    )
