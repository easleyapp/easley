"""Core app identity, quota, visibility and lifecycle-intent admissions.

This module owns the database-side app catalog: one empty app creation, the
workspace app allowance, stable origins, creator-only visibility and team
editing, and durable lifecycle requests. It never starts or stops a runtime,
builds source or serves traffic. Provider work and source staging consume the
records written here.

The request identities and stored timestamps use stable formats so an accepted
request replays here instead of creating a second app.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, ClassVar

from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..audit import AuditSource, record_history
from ..identity.credentials import stamp
from ..membership import active_member_condition, is_removed
from ..store import models

if TYPE_CHECKING:
    from ..store.database import Database

DEFAULT_APP_LIMIT = 3
"""Installation default for a workspace without an app-limit override."""

DEFAULT_REQUEST_WINDOW = timedelta(hours=24)
"""Longest accepted age of a create, deploy or lifecycle request."""

_REQUEST_FUTURE_SKEW = timedelta(minutes=5)
_NANO_TIMESTAMP = re.compile(
    r"(?P<prefix>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<fraction>\d{1,9}))?"
    r"(?P<offset>Z|[+-]\d{2}:\d{2})",
    re.ASCII,
)
_NAME = re.compile(r"^[a-z0-9-]{3,30}$")
_PER_APP_ORIGIN_MAX = 63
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

DESIRED_RUNNING = "running"
DESIRED_STOPPED = "stopped"
DESIRED_DELETED = "deleted"

STATE_RUNNING = "running"
STATE_STARTING = "starting"
STATE_STOPPING = "stopping"
STATE_DELETING = "deleting"
STATE_STOPPED = "stopped"
STATE_FAILED = "failed"
STATE_DELETED = "deleted"

OPERATION_CREATE = "create"
OPERATION_DEPLOY = "deploy"
OPERATION_RETRY = "retry"
OPERATION_START = "start"
OPERATION_STOP = "stop"
OPERATION_DELETE = "delete"

OPERATION_QUEUED = "queued"
OPERATION_RUNNING = "running"
OPERATION_COMPLETED = "completed"
OPERATION_FAILED = "failed"
OPERATION_SKIPPED = "skipped"
OPERATION_CANCELLED = "cancelled"

LIFECYCLE_ACTIONS = frozenset({OPERATION_START, OPERATION_STOP, OPERATION_DELETE})
LIFECYCLE_STAGE_PROVIDER_REMOVED = "provider-removed"
LIFECYCLE_STAGE_FILES_REMOVED = "files-removed"
_CLEANUP_STAGES = frozenset(
    {LIFECYCLE_STAGE_PROVIDER_REMOVED, LIFECYCLE_STAGE_FILES_REMOVED}
)

_BUSY_STATES = frozenset({STATE_STARTING, STATE_STOPPING, STATE_DELETING})
_TERMINAL_OPERATION_STATES = frozenset(
    {OPERATION_COMPLETED, OPERATION_FAILED, OPERATION_SKIPPED, OPERATION_CANCELLED}
)


class CatalogError(Exception):
    """A safe app-catalog refusal with a stable transport code."""

    code: ClassVar[str] = "internal_error"


class NotCreator(CatalogError):
    """The caller may not manage or read the requested app or workspace."""

    code = "not_creator"


class AppNotFound(CatalogError):
    """The app does not exist or is no longer addressable."""

    code = "app_not_found"


class InvalidRequest(CatalogError):
    """A request field is outside the accepted shape."""

    code = "invalid_request"


class VersionConflict(CatalogError):
    """The app changed after the caller read it."""

    code = "version_conflict"


class LifecycleConflict(VersionConflict):
    """The expected lifecycle control revision is stale."""


class RequestIdReused(CatalogError):
    """A request ID was replayed with different input."""

    code = "request_id_reused"


class RequestExpired(CatalogError):
    """A request timestamp is outside the accepted window."""

    code = "request_expired"


class AppNameTaken(VersionConflict):
    """A live app in the workspace already owns the name."""


class OriginTaken(VersionConflict):
    """The derived per-app origin label is already allocated."""


class AppDeleting(CatalogError):
    """The app has a durable delete intent."""

    code = "app_deleting"


class LifecycleBusy(CatalogError):
    """A lifecycle operation is already in flight."""

    code = "lifecycle_busy"


class AppStopped(CatalogError):
    """The app is stopped and cannot accept provider work."""

    code = "app_stopped"


class OperationConflict(CatalogError):
    """An operation already reached a terminal outcome."""

    code = "operation_conflict"


class OperatorUnsupported(CatalogError):
    """An operator tried to change an app it did not create."""

    code = "operator_action_unsupported"


class WorkspaceAppLimitReached(CatalogError):
    """Every app slot in the workspace is committed."""

    code = "workspace_app_limit_reached"

    def __init__(self, limit: int) -> None:
        self.limit = limit
        super().__init__(workspace_app_limit_message(limit))


class WorkspaceMemberNotFound(CatalogError):
    """The member does not belong to the requested workspace."""

    code = "member_not_found"


class TransferRecipientRequired(CatalogError):
    """Live apps need an active workspace member to receive creator authority."""

    code = "recipient_required"


class InvalidTransferRecipient(CatalogError):
    """The app transfer recipient cannot hold creator authority."""

    code = "invalid_recipient"


class AppTransferConflict(CatalogError):
    """An app must settle before its creator authority can move."""

    code = "app_transfer_conflict"


class StoreInvalid(CatalogError):
    """A stored app or workspace disagrees with the supported schema."""


def workspace_app_limit_message(limit: int) -> str:
    """Explain the effective allowance and how to release a slot."""
    noun = "app" if limit == 1 else "apps"
    return (
        f"Your workspace allows up to {limit} {noun}. Ask an Easley "
        "administrator to change the limit or have an app's creator delete an "
        "app to free a slot. Stopped apps still count."
    )


@dataclass(frozen=True, slots=True)
class Actor:
    """Authority rechecked against the workspace on every catalog write."""

    workspace_id: int
    user_id: int
    can_read: bool = False
    can_manage: bool = False
    can_use: bool = False
    operator: bool = False
    audit_source: AuditSource = field(default="unknown", compare=False)


@dataclass(frozen=True, slots=True)
class App:
    """One immutable app identity with its current durable lifecycle record."""

    id: str
    workspace_id: int
    creator_id: int
    name: str
    origin: str
    public: bool
    team_editing: bool
    current_version: int
    digest: str
    desired: str
    state: str
    control_revision: int
    lifecycle_action_id: int
    lifecycle_action: str
    lifecycle_stage: str
    lifecycle_detail: str
    port: int
    provider_handle: str
    active_version: int
    active_digest: str
    active_image_id: str
    active_container_id: str
    observed_attempt_version: int
    observed_version: int
    observed_digest: str
    observed_image_id: str
    observed_container_id: str
    runtime_outcome: str
    runtime_detail: str
    runtime_updated_at: str | None
    created_at: str
    updated_at: str
    deleted_at: str | None
    delete_outcome: str
    delete_detail: str

    @property
    def available(self) -> bool:
        """Report whether the app is intended to serve and settled running."""
        return (
            self.deleted_at is None
            and self.desired == DESIRED_RUNNING
            and self.state == STATE_RUNNING
        )

    @property
    def busy(self) -> bool:
        """Report whether a lifecycle operation is in flight."""
        return self.state in _BUSY_STATES

    @property
    def deleting(self) -> bool:
        """Report whether the app has a durable delete intent."""
        return self.desired == DESIRED_DELETED or self.deleted_at is not None

    @property
    def deleted(self) -> bool:
        """Report whether the app reached terminal deletion."""
        return self.deleted_at is not None


@dataclass(frozen=True, slots=True)
class AppOperation:
    """One durable accepted request and its execution outcome."""

    id: int
    app_id: str
    workspace_id: int
    actor_id: int
    kind: str
    source_version: int
    control_revision: int
    state: str
    stage: str
    detail: str
    logs: str
    stages: str
    request_hash: str
    request_fingerprint: str
    request_created_at: str | None
    submission_id: str
    result_metadata: str
    created_at: str
    started_at: str | None
    updated_at: str
    finished_at: str | None

    @property
    def queued(self) -> bool:
        """Report whether the operation is waiting for a worker."""
        return self.state == OPERATION_QUEUED

    @property
    def running(self) -> bool:
        """Report whether the operation is executing."""
        return self.state == OPERATION_RUNNING

    @property
    def terminal(self) -> bool:
        """Report whether the operation reached a settled outcome."""
        return self.state in _TERMINAL_OPERATION_STATES


@dataclass(frozen=True, slots=True)
class CreateAppResult:
    """The created or replayed app and its original creation outcome."""

    app: App
    operation: AppOperation
    result_metadata: str
    replayed: bool


@dataclass(frozen=True, slots=True)
class LifecycleResult:
    """The app after acceptance and the original queued lifecycle operation."""

    app: App
    operation: AppOperation


@dataclass(frozen=True, slots=True)
class AppQuota:
    """The effective app allowance for one workspace."""

    limit: int
    used: int
    remaining: int


@dataclass(frozen=True, slots=True)
class WorkspaceSummary:
    """The workspace plan and committed app usage."""

    plan: str
    app_quota: AppQuota


def new_app_id() -> str:
    """Return a fresh opaque app identifier that is never reused."""
    return "app_" + secrets.token_hex(16)


def valid_name(name: str) -> bool:
    """Report whether the name is a valid application name."""
    return _NAME.fullmatch(name) is not None


def validate_request_id(request_id: str) -> None:
    """Reject a request ID outside the printable 1-128 character shape."""
    if not 1 <= len(request_id) <= 128 or any(
        ord(char) < 0x20 or ord(char) > 0x7E for char in request_id
    ):
        raise InvalidRequest(
            "request_id must be 1 to 128 printable characters."
        )


def request_digest(value: str) -> str:
    """Hash one request identity for indexed storage."""
    return hashlib.sha256(value.encode()).hexdigest()


def operation_fingerprint(
    kind: str, app_id: str, expected_revision: int, created_at: datetime | str
) -> str:
    """Return the stable input identity of one lifecycle or deploy request."""
    _, created_text = _request_instant(created_at)
    return request_digest(
        "apps\x00"
        + kind
        + "\x00"
        + app_id
        + "\x00"
        + str(expected_revision)
        + "\x00"
        + created_text
    )


def create_fingerprint(name: str, created_at: datetime | str) -> str:
    """Return the stable input identity for one app creation."""
    _, created_text = _request_instant(created_at)
    payload = json.dumps(
        {"Name": name, "CreatedAt": created_text},
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def app_origin_suffix(app_id: str) -> str:
    """Return the deterministic short origin suffix for an app ID."""
    return hashlib.sha256(app_id.encode()).hexdigest()[:8]


def app_origin_label(name: str, app_id: str) -> str:
    """Return the stable origin label for an app name and ID."""
    suffix = app_origin_suffix(app_id)
    slug = _origin_slug(name) or "app"
    max_slug = _PER_APP_ORIGIN_MAX - len(suffix) - 1
    if len(slug) > max_slug:
        slug = slug[:max_slug]
    slug = slug.rstrip("-") or "app"
    return slug + "-" + suffix


def extend_origin_label(base: str, number: int) -> str:
    """Return a discriminator-suffixed label within the DNS length bound."""
    suffix = f"-{number}"
    max_base = _PER_APP_ORIGIN_MAX - len(suffix)
    base = base[:max_base].rstrip("-")
    return base + suffix


def reserved_host(host: str) -> bool:
    """Report whether the platform reserves the DNS label."""
    return host in _RESERVED_HOSTS


def check_user_workspace(
    session: Session, user_id: int, workspace_id: int
) -> None:
    """Recheck that an active user still belongs to the workspace."""
    actual = session.scalar(
        select(models.User.workspace_id).where(
            models.User.id == user_id,
            active_member_condition(models.User.id),
        )
    )
    if actual is None or actual != workspace_id:
        raise NotCreator("Only the app creator can manage this app.")


def member_app_ids(
    session: Session, workspace_id: int, member_id: int
) -> list[str]:
    """Return live app IDs created by one member in stable ID order."""
    if workspace_id < 1 or member_id < 1:
        return []
    return list(
        session.scalars(
            select(models.App.id)
            .where(
                models.App.workspace_id == workspace_id,
                models.App.creator_id == member_id,
                models.App.deleted_at.is_(None),
            )
            .order_by(models.App.id)
        )
    )


def transfer_member_apps(
    session: Session,
    workspace_id: int,
    member_id: int,
    recipient_id: int | None,
    now: datetime,
) -> list[str]:
    """Transfer a member's live apps to an active workspace member.

    The caller holds the service write transaction and must call this before
    recording the member as removed. App identity, address, source, data,
    settings and verified releases stay unchanged. Custom-domain management
    moves with the app and active bindings keep serving.
    """
    member = session.get(models.User, member_id) if member_id else None
    if (
        member is None
        or member.workspace_id != workspace_id
        or is_removed(session, member_id)
    ):
        raise WorkspaceMemberNotFound("That workspace member was not found.")
    moment = _instant(now)
    app_ids = member_app_ids(session, workspace_id, member_id)
    if not app_ids:
        return []
    if recipient_id is None:
        raise TransferRecipientRequired(
            "Choose an active workspace member to receive the member's apps."
        )
    recipient = session.get(models.User, recipient_id) if recipient_id > 0 else None
    if (
        recipient is None
        or recipient.id == member_id
        or recipient.workspace_id != workspace_id
        or is_removed(session, recipient.id)
    ):
        raise InvalidTransferRecipient(
            "Choose an active workspace member to receive the member's apps."
        )
    rows = list(
        session.scalars(
            select(models.App)
            .where(
                models.App.workspace_id == workspace_id,
                models.App.creator_id == member_id,
                models.App.id.in_(app_ids),
                models.App.deleted_at.is_(None),
            )
            .order_by(models.App.id)
        )
    )
    if [row.id for row in rows] != app_ids:
        raise AppTransferConflict("The member's apps changed. Reload and try again.")
    for row in rows:
        if row.state in _BUSY_STATES:
            raise AppTransferConflict(
                "Wait for the app's current operation to finish before "
                "removing this member."
            )
        in_flight = session.scalar(
            select(func.count())
            .select_from(models.AppOperation)
            .where(
                models.AppOperation.app_id == row.id,
                models.AppOperation.kind.in_(
                    (*LIFECYCLE_ACTIONS, OPERATION_RETRY)
                ),
                models.AppOperation.state.in_(
                    (OPERATION_QUEUED, OPERATION_RUNNING)
                ),
            )
        )
        if in_flight:
            raise AppTransferConflict(
                "Wait for the app's current operation to finish before "
                "removing this member."
            )
    for row in rows:
        row.creator_id = recipient.id
        row.control_revision += 1
        row.updated_at = stamp(moment)
        _transfer_app_domains(
            session, row.id, workspace_id, recipient.id, moment
        )
    session.flush()
    return app_ids


def fence_member_submissions(
    session: Session,
    workspace_id: int,
    member_id: int,
    now: datetime,
) -> list[str]:
    """Fence unfinished submissions authored by a departing member.

    Other members' submissions stay intact. Accepted revisions, receipts,
    releases and attachments are not removed. Call under the removal writer.
    """
    if workspace_id < 1 or member_id < 1:
        return []
    moment = _instant(now)
    operations = session.scalars(
        select(models.SubmissionOperation)
        .where(
            models.SubmissionOperation.workspace_id == workspace_id,
            models.SubmissionOperation.actor_id == member_id,
            models.SubmissionOperation.state.in_(("initializing", "open")),
        )
        .order_by(models.SubmissionOperation.id)
    ).all()
    for operation in operations:
        _fence_submission(session, operation, moment, reason="member_removed")
    if operations:
        session.flush()
    return [operation.id for operation in operations]


def get_app(
    db: Database, actor: Actor, app_id: str, *, manage: bool = False
) -> App:
    """Return one live app the actor may read or manage."""
    with db.read() as session:
        row = _load_app(session, app_id)
        _authorize_read(session, actor, row, manage=manage)
        return _app(row)


def workspace_summary(
    db: Database,
    actor: Actor,
    *,
    default_app_limit: int = DEFAULT_APP_LIMIT,
) -> WorkspaceSummary:
    """Return the plan and whole-workspace app usage for a member."""
    if (
        (not actor.can_read and not actor.can_manage)
        or actor.user_id == 0
        or actor.workspace_id == 0
    ):
        raise NotCreator("You do not have access to this workspace.")
    with db.read() as session:
        check_user_workspace(session, actor.user_id, actor.workspace_id)
        workspace = session.get(models.Workspace, actor.workspace_id)
        if workspace is None:
            raise StoreInvalid("The caller's workspace is missing.")
        if workspace.plan != "free":
            raise StoreInvalid("workspaces.plan is not a supported plan")
        limit = workspace.app_limit or default_app_limit
        used = session.scalar(
            select(func.count())
            .select_from(models.App)
            .where(
                models.App.workspace_id == actor.workspace_id,
                models.App.deleted_at.is_(None),
            )
        )
        return WorkspaceSummary(
            plan=workspace.plan,
            app_quota=AppQuota(
                limit=limit,
                used=used,
                remaining=max(0, limit - used),
            ),
        )


def create_app(
    db: Database,
    actor: Actor,
    name: str,
    request_id: str,
    request_created_at: datetime | str,
    *,
    now: datetime | None = None,
    request_window: timedelta = DEFAULT_REQUEST_WINDOW,
    default_app_limit: int = DEFAULT_APP_LIMIT,
    app_id: str | None = None,
    origin: str | None = None,
    provider_handle: str = "",
) -> CreateAppResult:
    """Create one empty private app, or replay the original creation.

    The transaction rechecks membership, replays a matching request, enforces
    the request window and the effective app allowance, then records the app and
    its completed create operation together.
    """
    if not actor.can_manage or actor.user_id == 0 or actor.workspace_id == 0:
        raise NotCreator("You do not have permission to create an app.")
    if not valid_name(name):
        raise InvalidRequest("Provide a valid app name.")
    validate_request_id(request_id)
    if request_created_at is None:
        raise InvalidRequest("A request timestamp is required.")
    moment = _instant(now)
    created_at, created_text = _request_instant(request_created_at)
    identifier = app_id or new_app_id()
    origin = origin if origin is not None else app_origin_label(name, identifier)
    fingerprint = create_fingerprint(name, created_text)
    request_hash = request_digest(request_id)

    with db.write() as session:
        check_user_workspace(session, actor.user_id, actor.workspace_id)
        existing = session.scalar(
            select(models.AppOperation).where(
                models.AppOperation.workspace_id == actor.workspace_id,
                models.AppOperation.actor_id == actor.user_id,
                models.AppOperation.kind == OPERATION_CREATE,
                models.AppOperation.request_hash == request_hash,
            )
        )
        if existing is not None:
            if existing.request_fingerprint != fingerprint:
                raise RequestIdReused(
                    "That request ID was already used with different input."
                )
            row = _load_app(session, existing.app_id)
            return CreateAppResult(
                app=_app(row),
                operation=_operation(existing),
                result_metadata=existing.result_metadata,
                replayed=True,
            )
        _check_request_window(created_at, request_window, moment)
        _check_app_quota(
            session, actor.workspace_id, default_app_limit
        )

        row = models.App(
            id=identifier,
            workspace_id=actor.workspace_id,
            creator_id=actor.user_id,
            name=name,
            origin=origin,
            current_version=0,
            digest="",
            public=0,
            desired=DESIRED_RUNNING,
            state=STATE_RUNNING,
            control_revision=0,
            lifecycle_action_id=0,
            lifecycle_action="",
            lifecycle_stage="",
            lifecycle_detail="",
            port=0,
            provider_handle=provider_handle,
            active_version=0,
            active_digest="",
            active_image_id="",
            active_container_id="",
            observed_attempt_version=0,
            observed_version=0,
            observed_digest="",
            observed_image_id="",
            observed_container_id="",
            runtime_outcome="",
            runtime_detail="",
            runtime_updated_at=None,
            created_at=stamp(moment),
            updated_at=stamp(moment),
            deleted_at=None,
            delete_outcome="",
            delete_detail="",
            team_editing=0,
        )
        session.add(row)
        try:
            session.flush()
        except IntegrityError as exc:
            raise _creation_conflict(exc) from exc

        result_metadata = json.dumps(
            {
                "app_id": identifier,
                "code": "created",
                "control_revision": 0,
                "current_version": 0,
                "desired": DESIRED_RUNNING,
                "digest": "",
                "name": name,
                "origin": origin,
                "public": False,
                "state": STATE_RUNNING,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        operation = models.AppOperation(
            app_id=identifier,
            workspace_id=actor.workspace_id,
            actor_id=actor.user_id,
            kind=OPERATION_CREATE,
            source_version=0,
            control_revision=0,
            state=OPERATION_COMPLETED,
            stage="created",
            detail="",
            logs="",
            stages="[]",
            request_hash=request_hash,
            request_fingerprint=fingerprint,
            request_created_at=created_text,
            submission_id="",
            result_metadata=result_metadata,
            created_at=stamp(moment),
            started_at=stamp(moment),
            updated_at=stamp(moment),
            finished_at=stamp(moment),
        )
        session.add(operation)
        session.flush()
        record_history(
            session, row.workspace_id, actor.user_id, "app_created", moment,
            detail=row.id, source=actor.audit_source, app_id=row.id, operation_id=operation.id,
        )
        return CreateAppResult(
            app=_app(row),
            operation=_operation(operation),
            result_metadata=result_metadata,
            replayed=False,
        )


def set_visibility(
    db: Database,
    actor: Actor,
    app_id: str,
    expected_revision: int,
    public: bool,
    *,
    now: datetime | None = None,
) -> App:
    """Change public visibility and record the activity in the same write.

    Only the creator may change it. An identical request at the current
    revision is idempotent, and a stopped app stays stopped.
    """
    moment = _instant(now)
    with db.write() as session:
        row = _load_app(session, app_id)
        _refuse_non_creator_operator(actor, row)
        if row.workspace_id != actor.workspace_id or row.deleted_at is not None:
            raise AppNotFound("That app was not found.")
        check_user_workspace(session, actor.user_id, actor.workspace_id)
        _require_creator(actor, row)
        if row.control_revision != expected_revision:
            raise LifecycleConflict(
                "The app changed since this request; reload and try again."
            )
        _check_visibility_gate(row)
        if bool(row.public) == public:
            return _app(row)

        actor_email = session.scalar(
            select(models.User.email).where(
                models.User.id == actor.user_id,
                active_member_condition(models.User.id),
            )
        )
        if actor_email is None:
            raise NotCreator("Only the app creator can manage this app.")
        row.public = int(public)
        row.control_revision += 1
        row.updated_at = stamp(moment)
        _record_visibility(
            session, row, actor.user_id, actor_email, public, moment
        )
        record_history(
            session, row.workspace_id, actor.user_id, "app_visibility_changed", moment,
            detail=f"{row.id}: {'public' if public else 'private'}",
            source=actor.audit_source, app_id=row.id,
            before={"public": not public}, after={"public": public},
        )
        session.flush()
        return _app(row)


def set_team_editing(
    db: Database,
    actor: Actor,
    app_id: str,
    expected_revision: int,
    enabled: bool,
    *,
    now: datetime | None = None,
) -> App:
    """Change creator-opted-in team editing.

    Disabling editing fences every unfinished collaborator submission in the
    same transaction.
    """
    moment = _instant(now)
    with db.write() as session:
        row = _load_app(session, app_id)
        _refuse_non_creator_operator(actor, row)
        if row.workspace_id != actor.workspace_id or row.deleted_at is not None:
            raise AppNotFound("That app was not found.")
        check_user_workspace(session, actor.user_id, actor.workspace_id)
        _require_creator(actor, row)
        if row.control_revision != expected_revision:
            raise LifecycleConflict(
                "The app changed since this request; reload and try again."
            )
        _check_visibility_gate(row)
        if bool(row.team_editing) == enabled:
            return _app(row)
        row.team_editing = int(enabled)
        row.control_revision += 1
        row.updated_at = stamp(moment)
        if not enabled:
            _fence_collaborator_submissions(
                session, row.id, row.creator_id, moment
            )
        record_history(
            session, row.workspace_id, actor.user_id, "app_team_editing_changed", moment,
            detail=f"{row.id}: {'enabled' if enabled else 'disabled'}",
            source=actor.audit_source, app_id=row.id,
            before={"team_editing": not enabled}, after={"team_editing": enabled},
        )
        session.flush()
        return _app(row)


def start_blocked_by_deployment(session: Session, app: App | models.App) -> bool:
    """Return whether Start must wait for a queued or running deploy or retry."""
    if app.desired != DESIRED_RUNNING:
        return False
    return session.scalar(
        select(models.AppOperation.id)
        .where(
            models.AppOperation.app_id == app.id,
            models.AppOperation.kind.in_((OPERATION_DEPLOY, OPERATION_RETRY)),
            models.AppOperation.state.in_((OPERATION_QUEUED, OPERATION_RUNNING)),
        )
        .limit(1)
    ) is not None


def begin_lifecycle(
    db: Database,
    actor: Actor,
    app_id: str,
    action: str,
    expected_revision: int,
    request_id: str,
    request_created_at: datetime | str,
    *,
    now: datetime | None = None,
    request_window: timedelta = DEFAULT_REQUEST_WINDOW,
) -> LifecycleResult:
    """Durably accept one creator Start, Stop or Delete request.

    A matching replay returns the original operation without queueing again. A
    fresh request checks membership and the expected control revision, queues one
    operation and persists the lifecycle intent before any provider work. A
    Delete also revokes app access keys and detaches custom domains.
    """
    if action not in LIFECYCLE_ACTIONS:
        raise InvalidRequest("That lifecycle action is not supported.")
    validate_request_id(request_id)
    if request_created_at is None:
        raise InvalidRequest("request_created_at is required.")
    moment = _instant(now)
    created_at, created_text = _request_instant(request_created_at)
    fingerprint = operation_fingerprint(
        action, app_id, expected_revision, created_text
    )
    request_hash = request_digest(request_id)

    with db.write() as session:
        row = _load_app(session, app_id)
        _refuse_non_creator_operator(actor, row)
        if row.workspace_id != actor.workspace_id:
            raise AppNotFound("That app was not found.")
        check_user_workspace(session, actor.user_id, actor.workspace_id)
        _require_creator(actor, row)
        if action != OPERATION_DELETE and row.deleted_at is not None:
            raise AppNotFound("That app was not found.")

        existing = session.scalar(
            select(models.AppOperation).where(
                models.AppOperation.workspace_id == actor.workspace_id,
                models.AppOperation.actor_id == actor.user_id,
                models.AppOperation.app_id == app_id,
                models.AppOperation.kind == action,
                models.AppOperation.request_hash == request_hash,
            )
        )
        if existing is not None:
            if existing.request_fingerprint != fingerprint:
                raise RequestIdReused(
                    "That request ID was already used with different input. "
                    "Use a new request ID."
                )
            return LifecycleResult(
                app=_app(row), operation=_operation(existing)
            )
        if row.deleted_at is not None:
            raise AppNotFound("That app was not found.")
        _check_request_window(
            created_at,
            request_window,
            moment,
            "That request is too old to retry. Reload and try again.",
        )
        if row.control_revision != expected_revision:
            raise LifecycleConflict(
                "The app changed since this request; reload and try again."
            )
        _check_lifecycle_begin(row, action)
        if action == OPERATION_START and start_blocked_by_deployment(session, row):
            raise LifecycleBusy(
                "Easley is already changing this app. Poll the app until "
                "its current operation finishes."
            )

        stage = action
        if (
            action == OPERATION_DELETE
            and row.lifecycle_action == OPERATION_DELETE
            and row.lifecycle_stage in _CLEANUP_STAGES
        ):
            stage = row.lifecycle_stage
        revision = row.control_revision + 1
        desired, state = _begin_intent(action)

        operation = models.AppOperation(
            app_id=app_id,
            workspace_id=row.workspace_id,
            actor_id=actor.user_id,
            kind=action,
            source_version=row.current_version,
            control_revision=revision,
            state=OPERATION_QUEUED,
            stage=stage,
            detail="",
            logs="",
            stages="[]",
            request_hash=request_hash,
            request_fingerprint=fingerprint,
            request_created_at=created_text,
            submission_id="",
            result_metadata="",
            created_at=stamp(moment),
            started_at=None,
            updated_at=stamp(moment),
            finished_at=None,
        )
        session.add(operation)
        session.flush()

        record_history(
            session, row.workspace_id, actor.user_id, f"app_{action}_requested", moment,
            detail=f"{row.id}, operation {operation.id}",
            source=actor.audit_source, app_id=row.id, operation_id=operation.id,
            source_version=operation.source_version,
        )
        if action == OPERATION_DELETE:
            revoke_deleted_app_access(session, operation, moment, source=actor.audit_source)

        operation.result_metadata = json.dumps(
            {
                "action": action,
                "app_id": app_id,
                "code": "accepted",
                "control_revision": revision,
                "operation_id": operation.id,
                "source_version": row.current_version,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        row.desired = desired
        row.state = state
        row.control_revision = revision
        row.lifecycle_action_id = operation.id
        row.lifecycle_action = action
        row.lifecycle_stage = stage
        row.lifecycle_detail = ""
        row.updated_at = stamp(moment)
        session.flush()
        return LifecycleResult(app=_app(row), operation=_operation(operation))


def queue_retry(
    db: Database, actor: Actor, app_id: str, request_id: str,
    request_created_at: datetime | str, *, request_window: timedelta = DEFAULT_REQUEST_WINDOW,
) -> models.AppOperation:
    """Queue accepted source under a creator's replay-safe retry request."""
    validate_request_id(request_id)
    moment = _instant(None)
    created_at, created_text = _request_instant(request_created_at)
    request_hash = request_digest(request_id)
    fingerprint = operation_fingerprint(
        OPERATION_RETRY, app_id, 0, created_text
    )
    with db.write() as session:
        app = _load_app(session, app_id)
        _authorize_read(session, actor, app, manage=True)
        _refuse_non_creator_operator(actor, app)
        _require_creator(actor, app)
        check_user_workspace(session, actor.user_id, app.workspace_id)
        prior = session.scalar(select(models.AppOperation).where(
            models.AppOperation.workspace_id == app.workspace_id,
            models.AppOperation.actor_id == actor.user_id,
            models.AppOperation.app_id == app.id,
            models.AppOperation.kind == OPERATION_RETRY,
            models.AppOperation.request_hash == request_hash,
        ))
        if prior is not None:
            if prior.request_fingerprint != fingerprint:
                raise RequestIdReused("That request ID was already used with different input. Use a new request ID.")
            return prior
        _check_request_window(created_at, request_window, moment)
        _check_visibility_gate(app)
        if app.desired != DESIRED_RUNNING:
            raise AppStopped("That app is stopped. Start it before deploying.")
        if not app.current_version:
            raise VersionConflict("That app has no accepted source yet.")
        operation = models.AppOperation(
            app_id=app.id, workspace_id=app.workspace_id, actor_id=actor.user_id,
            kind=OPERATION_RETRY, source_version=app.current_version,
            control_revision=app.control_revision, state=OPERATION_QUEUED,
            stage="queued", detail="", logs="", stages="[]", request_hash=request_hash,
            request_fingerprint=fingerprint, request_created_at=created_text,
            submission_id="", result_metadata="", created_at=stamp(moment),
            started_at=None, updated_at=stamp(moment), finished_at=None,
        )
        session.add(operation)
        session.flush()
        record_history(
            session, app.workspace_id, actor.user_id, "app_retry_requested", moment,
            detail=f"{app.id}, operation {operation.id}",
            source=actor.audit_source, app_id=app.id, operation_id=operation.id,
            source_version=operation.source_version,
        )
        return operation


def check_app_publish(db: Database, app_id: str) -> None:
    """Refuse publication for a deleting app or one with a lifecycle in flight."""
    with db.read() as session:
        row = _load_app(session, app_id)
        if _deleting(row):
            raise AppDeleting("That app is being deleted.")
        if _busy(row):
            raise LifecycleBusy(
                "Easley is already changing this app. Poll the app until its "
                "current operation finishes."
            )


def check_app_deploy(
    db: Database, app_id: str, lifecycle_action_id: int = 0
) -> None:
    """Refuse provider work for a deleting, stopped or busy app."""
    with db.read() as session:
        row = _load_app(session, app_id)
        if _deleting(row):
            raise AppDeleting("That app is being deleted.")
        if lifecycle_action_id:
            if (
                row.state == STATE_STARTING
                and row.lifecycle_action_id == lifecycle_action_id
            ):
                return
            raise LifecycleConflict(
                "The app changed since this request; reload and try again."
            )
        if row.desired == DESIRED_STOPPED:
            raise AppStopped("That app is stopped. Start it before deploying.")
        if _busy(row):
            raise LifecycleBusy(
                "Easley is already changing this app. Poll the app until its "
                "current operation finishes."
            )


def _deleting(row: models.App) -> bool:
    return row.desired == DESIRED_DELETED or row.deleted_at is not None


def _busy(row: models.App) -> bool:
    return row.state in _BUSY_STATES


def _request_instant(value: datetime | str) -> tuple[datetime, str]:
    """Return one request instant as UTC time and exact RFC 3339 nanosecond text."""
    if isinstance(value, datetime):
        moment = _instant(value)
        return moment, stamp(moment)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Expected an RFC 3339 timestamp")
    match = _NANO_TIMESTAMP.fullmatch(value.strip())
    if match is None:
        raise ValueError("Expected an RFC 3339 timestamp")
    offset = match.group("offset")
    base = match.group("prefix") + (
        "+00:00" if offset == "Z" else offset
    )
    try:
        moment = datetime.fromisoformat(base)
    except ValueError:
        raise ValueError("Expected an RFC 3339 timestamp") from None
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("Expected an RFC 3339 timestamp")
    moment = moment.astimezone(UTC)
    fraction = match.group("fraction") or ""
    nanoseconds = int(fraction.ljust(9, "0")) if fraction else 0
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if nanoseconds:
        text += "." + f"{nanoseconds:09d}".rstrip("0")
    return moment.replace(microsecond=nanoseconds // 1000), text + "Z"


def _instant(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Expected an aware timestamp")
    return value.astimezone(UTC)


def _origin_slug(name: str) -> str:
    out = bytearray()
    pending = False
    for byte in name.encode("utf-8"):
        if 65 <= byte <= 90:
            byte += 32
        if 97 <= byte <= 122 or 48 <= byte <= 57:
            if pending and out:
                out.append(45)
                pending = False
            out.append(byte)
        elif out:
            pending = True
    return out.decode("ascii")


def _load_app(session: Session, app_id: str) -> models.App:
    row = session.get(models.App, app_id) if app_id else None
    if row is None:
        raise AppNotFound("That app was not found.")
    return row


def _authorize_read(
    session: Session, actor: Actor, row: models.App, *, manage: bool
) -> None:
    if row.deleted_at is not None:
        raise AppNotFound("That app was not found.")
    if actor.operator:
        if actor.user_id == 0 or is_removed(session, actor.user_id):
            raise NotCreator("Only the app creator can manage this app.")
        return
    if (
        actor.workspace_id == 0
        or actor.user_id == 0
        or row.workspace_id != actor.workspace_id
    ):
        raise AppNotFound("That app was not found.")
    if manage:
        if not actor.can_manage or row.creator_id != actor.user_id:
            raise NotCreator("Only the app creator can manage this app.")
    elif not actor.can_read and not actor.can_manage:
        raise NotCreator("You do not have access to that app.")
    check_user_workspace(session, actor.user_id, actor.workspace_id)
    if row.deleted_at is not None:
        raise AppNotFound("That app was not found.")


def _require_creator(actor: Actor, row: models.App) -> None:
    if not actor.operator and not actor.can_manage:
        raise NotCreator("Only the app creator can manage this app.")
    if row.creator_id != actor.user_id:
        raise NotCreator("Only the app creator can manage this app.")


def _refuse_non_creator_operator(actor: Actor, row: models.App) -> None:
    if actor.operator and actor.user_id != row.creator_id:
        raise OperatorUnsupported(
            "Operator-initiated changes are not supported yet: they need "
            "persisted creator attribution."
        )


def _check_app_quota(
    session: Session, workspace_id: int, default_app_limit: int
) -> None:
    workspace = session.get(models.Workspace, workspace_id)
    if workspace is None:
        raise StoreInvalid("The caller's workspace is missing.")
    limit = workspace.app_limit or default_app_limit
    used = session.scalar(
        select(func.count())
        .select_from(models.App)
        .where(
            models.App.workspace_id == workspace_id,
            models.App.deleted_at.is_(None),
        )
    )
    if used >= limit:
        raise WorkspaceAppLimitReached(limit)


def _check_request_window(
    created_at: datetime,
    window: timedelta,
    now: datetime,
    message: str = "That request is too old. Start a new request.",
) -> None:
    if window <= timedelta(0):
        window = DEFAULT_REQUEST_WINDOW
    if now - created_at >= window or created_at - now > _REQUEST_FUTURE_SKEW:
        raise RequestExpired(message)


def _check_visibility_gate(row: models.App) -> None:
    if _deleting(row):
        raise AppDeleting("That app is being deleted.")
    if _busy(row):
        raise LifecycleBusy(
            "Easley is already changing this app. Poll the app until its "
            "current operation finishes."
        )


def _check_lifecycle_begin(row: models.App, action: str) -> None:
    if row.deleted_at is not None or row.desired == DESIRED_DELETED:
        if action != OPERATION_DELETE:
            raise AppDeleting("That app is being deleted.")
        if _busy(row):
            raise LifecycleBusy(
                "Easley is already changing this app. Poll the app until its "
                "current operation finishes."
            )
        return
    if _busy(row):
        raise LifecycleBusy(
            "Easley is already changing this app. Poll the app until its "
            "current operation finishes."
        )


def _begin_intent(action: str) -> tuple[str, str]:
    if action == OPERATION_START:
        return DESIRED_RUNNING, STATE_STARTING
    if action == OPERATION_STOP:
        return DESIRED_STOPPED, STATE_STOPPING
    return DESIRED_DELETED, STATE_DELETING


def _record_visibility(
    session: Session,
    row: models.App,
    actor_id: int,
    actor_email: str,
    public: bool,
    moment: datetime,
) -> None:
    session.add(
        models.AppActivity(
            created_at=_activity_stamp(moment),
            workspace_id=row.workspace_id,
            app_id=row.id,
            name=row.name,
            event="visibility",
            actor_user_id=actor_id,
            actor_email=actor_email[:254],
            auth="session",
            method="",
            path="",
            status=0,
            duration_ms=0,
            bytes=0,
            detail="made public" if public else "made private",
        )
    )


def _activity_stamp(value: datetime) -> str:
    moment = value.astimezone(UTC)
    return (
        moment.strftime("%Y-%m-%dT%H:%M:%S")
        + f".{moment.microsecond:06d}000Z"
    )


def _fence_collaborator_submissions(
    session: Session,
    app_id: str,
    creator_id: int,
    moment: datetime,
    *,
    reason: str = "team_editing_disabled",
) -> None:
    pending = session.scalars(
        select(models.SubmissionOperation).where(
            models.SubmissionOperation.app_id == app_id,
            models.SubmissionOperation.actor_id != creator_id,
            models.SubmissionOperation.state.in_(("initializing", "open")),
        )
    ).all()
    for operation in pending:
        _fence_submission(session, operation, moment, reason=reason)


def _fence_submission(
    session: Session,
    operation: models.SubmissionOperation,
    moment: datetime,
    *,
    reason: str,
) -> None:
    reclaimed_bytes = operation.occupied_bytes
    reclaimed_objects = operation.occupied_objects
    operation.state = "conflicted"
    operation.reserved_bytes = 0
    operation.reserved_objects = 0
    operation.payload_cleanup = "pending"
    operation.cleanup_reason = reason
    operation.cleanup_due_at = stamp(moment)
    operation.terminal_at = stamp(moment)
    operation.updated_at = stamp(moment)
    session.add(
        models.SubmissionCleanupTask(
            operation_id=operation.id,
            app_id=operation.app_id,
            payload_ref=operation.id,
            state="pending",
            reason=reason,
            attempts=0,
            reclaim_bytes=reclaimed_bytes,
            reclaim_objects=reclaimed_objects,
            next_due_at=stamp(moment),
            created_at=stamp(moment),
            updated_at=stamp(moment),
            finished_at=None,
        )
    )


def _transfer_app_domains(
    session: Session,
    app_id: str,
    workspace_id: int,
    recipient_id: int,
    moment: datetime,
) -> None:
    """Hand app-first domain management to the new app creator.

    Legacy workspace-managed registrations keep their workspace owner. Active
    bindings, verified releases, pending drafts, provider state, generation,
    leases, probes and site sessions stay unchanged; the revision and group
    actor recheck fence stale authority from the previous app creator.
    """
    groups = session.scalars(
        select(models.CustomDomainGroup)
        .where(
            models.CustomDomainGroup.workspace_id == workspace_id,
            models.CustomDomainGroup.app_id == app_id,
            models.CustomDomainGroup.removed_at.is_(None),
        )
        .order_by(models.CustomDomainGroup.id)
    ).all()
    for group in groups:
        setup = session.get(models.CustomDomainAppSetup, group.id)
        if setup is None or group.actor_id == recipient_id:
            continue
        group.actor_id = recipient_id
        group.revision += 1
        group.updated_at = stamp(moment)
        _terminal_domain_receipts(session, group.id, moment)


def _terminal_domain_receipts(
    session: Session, group_id: str, moment: datetime
) -> None:
    session.execute(
        update(models.CustomDomainAddReceipt)
        .where(models.CustomDomainAddReceipt.group_id == group_id)
        .values(
            group_id=None,
            terminal_at=func.coalesce(
                models.CustomDomainAddReceipt.terminal_at, stamp(moment)
            ),
        )
    )


def revoke_deleted_app_access(
    session: Session, operation: models.AppOperation, moment: datetime, *, source: AuditSource,
) -> None:
    keys = session.execute(
        delete(models.AppAccessKey).where(models.AppAccessKey.app_id == operation.app_id)
    ).rowcount
    domains = detach_custom_domains(session, operation.app_id, moment)
    if not (keys or domains):
        return
    actor = session.get(models.User, operation.actor_id)
    if actor is None or actor.workspace_id != operation.workspace_id:
        return
    for action, count, label in (
        ("app_keys_revoked", keys, "App keys revoked"),
        ("app_domains_detached", domains, "Domain registrations detached"),
    ):
        if count:
            record_history(
                session, operation.workspace_id, actor.id, action, moment,
                detail=f"{label}: {count}", source=source, outcome="completed",
                actor_type="system" if source == "system" else "account",
                app_id=operation.app_id, operation_id=operation.id, count=count,
                reason="app_deleted",
            )


def detach_custom_domains(
    session: Session, app_id: str, moment: datetime
) -> int:
    """Revoke custom-domain authority for an app in the caller's transaction."""
    groups = session.scalars(
        select(models.CustomDomainGroup.id).where(
            models.CustomDomainGroup.app_id == app_id
        )
    ).all()
    for group_id in groups:
        session.execute(
            delete(models.Session).where(
                models.Session.id.in_(
                    select(models.CustomDomainSession.session_id).where(
                        models.CustomDomainSession.group_id == group_id
                    )
                )
            )
        )
        session.execute(
            delete(models.HandoffCode).where(
                models.HandoffCode.code_hash.in_(
                    select(models.CustomDomainHandoffCode.code_hash).where(
                        models.CustomDomainHandoffCode.group_id == group_id
                    )
                )
            )
        )
        session.execute(
            delete(models.CustomDomainProbe).where(
                models.CustomDomainProbe.group_id == group_id
            )
        )
        session.execute(
            update(models.CustomDomainGroup)
            .where(models.CustomDomainGroup.id == group_id)
            .values(
                app_id=None,
                intent="none",
                generation=models.CustomDomainGroup.generation + 1,
                revision=models.CustomDomainGroup.revision + 1,
                updated_at=stamp(moment),
            )
        )
    return len(groups)


def _creation_conflict(exc: IntegrityError) -> CatalogError:
    message = str(exc.orig)
    if "apps.origin" in message:
        return OriginTaken(
            "The app's address is already in use. Start a new request."
        )
    if "apps.provider_handle" in message:
        return VersionConflict("That hosting identity is already in use.")
    return AppNameTaken(
        "An app already uses that name in this workspace."
    )


def _app(row: models.App) -> App:
    return App(
        id=row.id,
        workspace_id=row.workspace_id,
        creator_id=row.creator_id,
        name=row.name,
        origin=row.origin,
        public=bool(row.public),
        team_editing=bool(row.team_editing),
        current_version=row.current_version,
        digest=row.digest,
        desired=row.desired,
        state=row.state,
        control_revision=row.control_revision,
        lifecycle_action_id=row.lifecycle_action_id,
        lifecycle_action=row.lifecycle_action,
        lifecycle_stage=row.lifecycle_stage,
        lifecycle_detail=row.lifecycle_detail,
        port=row.port,
        provider_handle=row.provider_handle,
        active_version=row.active_version,
        active_digest=row.active_digest,
        active_image_id=row.active_image_id,
        active_container_id=row.active_container_id,
        observed_attempt_version=row.observed_attempt_version,
        observed_version=row.observed_version,
        observed_digest=row.observed_digest,
        observed_image_id=row.observed_image_id,
        observed_container_id=row.observed_container_id,
        runtime_outcome=row.runtime_outcome,
        runtime_detail=row.runtime_detail,
        runtime_updated_at=row.runtime_updated_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
        deleted_at=row.deleted_at,
        delete_outcome=row.delete_outcome,
        delete_detail=row.delete_detail,
    )


def _operation(row: models.AppOperation) -> AppOperation:
    if row.id is None:
        raise StoreInvalid("An operation has no identifier.")
    return AppOperation(
        id=row.id,
        app_id=row.app_id,
        workspace_id=row.workspace_id,
        actor_id=row.actor_id,
        kind=row.kind,
        source_version=row.source_version,
        control_revision=row.control_revision,
        state=row.state,
        stage=row.stage,
        detail=row.detail,
        logs=row.logs,
        stages=row.stages,
        request_hash=row.request_hash,
        request_fingerprint=row.request_fingerprint,
        request_created_at=row.request_created_at,
        submission_id=row.submission_id,
        result_metadata=row.result_metadata,
        created_at=row.created_at,
        started_at=row.started_at,
        updated_at=row.updated_at,
        finished_at=row.finished_at,
    )
