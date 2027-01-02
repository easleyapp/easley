"""Dashboard, app lifecycle, history, Connect and workspace member pages.

Handlers check session-bound CSRF tokens on form submissions. Dashboard
responses contain metadata only. Source bytes, provider details and raw
records stay private.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from ..api_routes import _app_view, _list_apps, _parse_time
from ..apps import catalog
from ..apps.submissions import SubmissionError
from ..audit import AUDIT_OUTCOMES, AUDIT_SOURCES, AuditFilter
from .. import workspace_policy
from ..identity import invites, login
from ..identity.browser_routes import _clear_cookie, _clear_signup_cookies
from ..identity.credentials import (
    Identity,
    control_session,
    new_token,
    utcnow,
    valid_csrf,
)
from ..identity.http import (
    InvalidForm,
    csrf_for_session,
    current_identity,
    read_cookie,
    read_form,
)
from ..identity.signup import (
    InvalidEmail,
    MemberLimitReached,
    MembershipConflict,
    invite_is_live,
    member_usage,
)
from ..mail import Message
from ..membership import active_member_condition
from ..source.validate import valid_name as valid_app_name
from ..store import models
from ..store.database import Database
from ..web.chrome import PageChrome
from ..web.context import (
    AdminHistoryEvent,
    AppView,
    AuditFilterView,
    ConnectData,
    ConnectionRecoveryData,
    DeleteConfirmData,
    HistoryData,
    HomeData,
    RevisionView,
    RestoreConfirmData,
    WorkspaceMember,
    WorkspaceMembersData,
    WorkspaceQuota,
)
from .audit_view import (
    audit_entries,
    audit_export,
    audit_url,
    parse_audit_cursor,
    parse_audit_filters,
    parse_audit_format,
)

router = APIRouter()
_LOG = logging.getLogger(__name__)

_AUDIT_OUTCOME_OPTIONS = tuple(sorted(AUDIT_OUTCOMES))
_AUDIT_SOURCE_OPTIONS = tuple(sorted(AUDIT_SOURCES))
_READ = ["GET", "HEAD"]
_SMALL_FORM = 8 << 10
_MEMBER_PAGE_SIZE = 50

_STALE_FORM = "This page was out of date. Reload the dashboard and try again."
_CREATOR_ONLY = "Only the app’s creator can manage this app."
_HISTORY_DENIED = (
    "Only a current member of this app's workspace can view its source history."
)
_SOURCE_EDIT_DENIED = (
    "Only this app's creator or an enabled team member can change its source."
)
_HISTORY_BUSY = (
    "An action is already in progress for this app. Reload the history page and "
    "try again."
)
_HISTORY_STALE = "This history page was out of date. Reload it and try again."

_REQUEST_CLOCK_SKEW = timedelta(minutes=5)
_DEFAULT_HISTORY_LIMIT = 25
_MAX_HISTORY_LIMIT = 100

_APP_ID = re.compile(r"[a-z0-9_-]{4,64}")
_REQUEST_ID = re.compile(r"[0-9A-Fa-f_-]{16,128}")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:[.,][0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)

_SECURE_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}

_CONNECT_TOOLS = {"claude", "chatgpt", "claude-code", "codex", "others"}

_CATALOG_ERRORS: dict[str, tuple[int, str]] = {
    "not_creator": (403, _CREATOR_ONLY),
    "app_not_found": (404, "App not found."),
    "operation_not_found": (404, "App not found."),
    "app_deleting": (409, "This app is being deleted."),
    "app_stopped": (
        409,
        "This app is stopped. Use Start on the dashboard to serve it again.",
    ),
    "lifecycle_busy": (
        409,
        "An action is already in progress for this app. Reload the dashboard and "
        "try again.",
    ),
    "operation_conflict": (409, _STALE_FORM),
    "version_conflict": (409, _STALE_FORM),
    "request_id_reused": (409, _STALE_FORM),
    "request_expired": (409, _STALE_FORM),
    "invalid_request": (409, _STALE_FORM),
    "runtime_unavailable": (
        503,
        "App hosting is not available right now. Contact your workspace operator.",
    ),
    "staging_unavailable": (
        503,
        "Easley is temporarily unable to stage that change. Try again shortly.",
    ),
    "staged_source_unavailable": (
        503,
        "Easley cannot read this app's accepted source. Contact your workspace "
        "operator.",
    ),
    "recovery_required": (
        503,
        "Easley is reconciling this app's source history. Try again shortly.",
    ),
    "limit_exceeded": (
        413,
        "That change is larger than the configured result budget.",
    ),
    "workspace_app_limit_reached": (
        409,
        "Your workspace has reached its app limit.",
    ),
    "internal_error": (
        500,
        "Easley could not complete this action. Try again.",
    ),
}

_COLLAB_STALE_CODES = frozenset(
    {
        "operation_conflict",
        "version_conflict",
        "submission_revision_conflict",
        "source_changed",
        "request_id_reused",
        "request_expired",
        "invalid_request",
    }
)


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------


def _page(
    request: Request, method: str, data: object, *, status: int = 200
) -> HTMLResponse:
    body = getattr(request.app.state.renderer, method)(data)
    return HTMLResponse(body, status_code=status, headers=_SECURE_HEADERS)


def _attach_cookies(response: Response, cookies: list[str]) -> Response:
    for value in cookies:
        response.headers.append("set-cookie", value)
    return response


def _error_page(state, status: int, message: str) -> HTMLResponse:
    body = state.renderer.error(message, state.config.base_url)
    return HTMLResponse(body, status_code=status, headers=_SECURE_HEADERS)


def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303, headers=_SECURE_HEADERS)


def _redirect_path(request: Request, path: str) -> RedirectResponse:
    if request.url.query:
        path += "?" + request.url.query
    return RedirectResponse(path, status_code=308, headers=_SECURE_HEADERS)


def _session_csrf(
    state, request: Request, identity: Identity
) -> tuple[str, list[str]]:
    """Resolve the session CSRF token, keeping any cookie rotation headers."""
    holder = Response()
    token = csrf_for_session(
        state.database, state.config, request, holder, identity
    )
    return token or "", holder.headers.getlist("set-cookie")


def _signed_in_chrome(
    state, identity: Identity, csrf: str
) -> PageChrome:
    return PageChrome(
        account_email=identity.user.email,
        account_is_admin=state.config.is_admin(identity.user.email),
        account_csrf_token=csrf,
        signed_in=True,
    )


def _workspace_name(workspace: models.Workspace) -> str:
    name = (workspace.name or "").strip()
    return name or (workspace.domain or "")


def _is_personal(workspace: models.Workspace) -> bool:
    return workspace.kind == "personal"


def _is_owner(identity: Identity) -> bool:
    workspace = identity.workspace
    return _is_personal(workspace) and (
        identity.user.email.casefold() == (workspace.owner_email or "").casefold()
    )


@dataclass(frozen=True, slots=True)
class _WorkspaceAuditPage:
    chrome: PageChrome
    workspace_name: str
    history: list[AdminHistoryEvent]
    history_before: int
    history_next_before: int
    audit_filters: AuditFilterView
    audit_form_action: str
    audit_clear_url: str
    audit_export_json_url: str
    audit_export_csv_url: str
    audit_hidden_fields: tuple[tuple[str, str], ...]
    audit_app_options: tuple[tuple[str, str], ...]
    audit_action_options: tuple[tuple[str, str], ...]
    audit_outcome_options: tuple[str, ...]
    audit_source_options: tuple[str, ...]
    history_newest_url: str
    history_older_url: str


def _workspace_audit_urls(
    filters: AuditFilter, *, next_before: int
) -> dict[str, object]:
    filter_values = filters.as_params()
    path = "/workspace/audit"
    export_path = f"{path}/export"
    return {
        "audit_filters": AuditFilterView.from_params(filter_values),
        "audit_form_action": path,
        "audit_clear_url": path,
        "audit_export_json_url": audit_url(export_path, {**filter_values, "format": "json"}),
        "audit_export_csv_url": audit_url(export_path, {**filter_values, "format": "csv"}),
        "audit_hidden_fields": (),
        "audit_outcome_options": _AUDIT_OUTCOME_OPTIONS,
        "audit_source_options": _AUDIT_SOURCE_OPTIONS,
        "history_newest_url": audit_url(path, filter_values),
        "history_older_url": (
            audit_url(path, {**filter_values, "before": str(next_before)})
            if next_before
            else ""
        ),
    }


def _workspace_audit(request: Request, *, export: bool) -> Response:
    state = request.app.state
    token = read_cookie(state.config, request, "easley_session")
    now = utcnow()
    with state.database.read() as session:
        identity = control_session(session, token, now)
        if identity is None:
            return _redirect("/login?return_to=%2Fworkspace%2Faudit")
        if not _is_owner(identity):
            return _error_page(state, 403, "Only the workspace owner can view its audit log.")
        try:
            filters = parse_audit_filters(request.query_params)
        except ValueError:
            return _error_page(state, 400, "That audit filter is not valid.")
        try:
            before = parse_audit_cursor(request.query_params, "before")
        except ValueError:
            return _error_page(state, 400, "That audit cursor is invalid.")
        export_format = "json"
        if export:
            try:
                export_format = parse_audit_format(request.query_params)
            except ValueError:
                return _error_page(state, 400, "That audit download format is not valid.")
        workspace_id = identity.workspace.id
        if export:
            return audit_export(
                session,
                workspace_id,
                before,
                "/workspace/audit/export",
                owner_view=True,
                filters=filters,
                export_format=export_format,
            )
        audit = audit_entries(
            session,
            workspace_id,
            before,
            owner_view=True,
            filters=filters,
        )
    csrf, cookies = _session_csrf(state, request, identity)
    if not csrf:
        return _redirect("/login?return_to=%2Fworkspace%2Faudit")
    page = _WorkspaceAuditPage(
        chrome=_signed_in_chrome(state, identity, csrf),
        workspace_name=_workspace_name(identity.workspace),
        history=audit.events,
        history_before=before,
        history_next_before=audit.next_before,
        audit_app_options=audit.app_options,
        audit_action_options=audit.action_options,
        **_workspace_audit_urls(filters, next_before=audit.next_before),
    )
    body = state.renderer.render("workspace_audit.html", page)
    return _attach_cookies(HTMLResponse(body, headers=_SECURE_HEADERS), cookies)


@router.api_route("/workspace/audit", methods=_READ)
def workspace_audit(request: Request) -> Response:
    return _workspace_audit(request, export=False)


@router.get("/workspace/audit/export")
def export_workspace_audit(request: Request) -> Response:
    return _workspace_audit(request, export=True)


def _actor(identity: Identity) -> catalog.Actor:
    return catalog.Actor(
        workspace_id=identity.workspace.id,
        user_id=identity.user.id,
        can_read=True,
        can_manage=True,
        audit_source="dashboard",
    )


def _valid_app_id(value: str) -> bool:
    return _APP_ID.fullmatch(value) is not None


def _can_manage(actor: catalog.Actor, app: catalog.App) -> bool:
    return (
        actor.can_manage
        and actor.user_id != 0
        and app.workspace_id == actor.workspace_id
        and app.creator_id == actor.user_id
        and not app.deleted
    )


def _can_edit(actor: catalog.Actor, app: catalog.App) -> bool:
    return (
        actor.can_manage
        and actor.user_id != 0
        and actor.workspace_id == app.workspace_id
        and not app.deleted
        and not app.deleting
        and (app.creator_id == actor.user_id or bool(app.team_editing))
    )


# ---------------------------------------------------------------------------
# Form parsing and failures
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _LifecycleForm:
    app_id: str
    revision: int
    request_id: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class _RestoreForm:
    app_id: str
    version: int
    base_version: int
    request_id: str
    created_at: datetime


def _parse_created_at(raw: str) -> datetime | None:
    raw = raw.strip()
    if _TIMESTAMP.fullmatch(raw) is None:
        return None
    try:
        value = datetime.fromisoformat(raw.replace(",", "."))
    except ValueError:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return None
    value = value.astimezone(UTC)
    if value > datetime.now(UTC) + _REQUEST_CLOCK_SKEW:
        return None
    return value


def _lifecycle_form(
    state, app_id: str, form: dict[str, str]
) -> tuple[_LifecycleForm | None, HTMLResponse | None]:
    app_id = app_id.strip()
    if not _valid_app_id(app_id):
        return None, _error_page(state, 409, _STALE_FORM)
    try:
        revision = int((form.get("revision") or "").strip())
    except ValueError:
        return None, _error_page(state, 409, _STALE_FORM)
    if revision < 0:
        return None, _error_page(state, 409, _STALE_FORM)
    request_id = (form.get("request_id") or "").strip()
    if _REQUEST_ID.fullmatch(request_id) is None:
        return None, _error_page(state, 409, _STALE_FORM)
    created_at = _parse_created_at(form.get("request_created_at") or "")
    if created_at is None:
        return None, _error_page(state, 409, _STALE_FORM)
    return (
        _LifecycleForm(app_id, revision, request_id, created_at),
        None,
    )


def _restore_form(
    state, app_id: str, form: dict[str, str]
) -> tuple[_RestoreForm | None, HTMLResponse | None]:
    app_id = app_id.strip()
    if not _valid_app_id(app_id):
        return None, _error_page(state, 409, _STALE_FORM)
    try:
        version = int((form.get("version") or "").strip())
    except ValueError:
        return None, _error_page(state, 409, _STALE_FORM)
    if version <= 0:
        return None, _error_page(state, 409, _STALE_FORM)
    try:
        base_version = int((form.get("base_version") or "").strip())
    except ValueError:
        return None, _error_page(state, 409, _STALE_FORM)
    if base_version < 0:
        return None, _error_page(state, 409, _STALE_FORM)
    request_id = (form.get("request_id") or "").strip()
    if _REQUEST_ID.fullmatch(request_id) is None:
        return None, _error_page(state, 409, _STALE_FORM)
    created_at = _parse_created_at(form.get("request_created_at") or "")
    if created_at is None:
        return None, _error_page(state, 409, _STALE_FORM)
    return (
        _RestoreForm(app_id, version, base_version, request_id, created_at),
        None,
    )


def _read_app(state, actor: catalog.Actor, app_id: str) -> catalog.App:
    return catalog.get_app(state.database, actor, app_id)


def _app_read_error(state, exc: Exception, *, history: bool = False):
    if isinstance(exc, catalog.AppNotFound):
        return _error_page(state, 404, "App not found.")
    if isinstance(exc, catalog.NotCreator):
        message = _HISTORY_DENIED if history else _CREATOR_ONLY
        return _error_page(state, 403, message)
    _LOG.error("dashboard: read app failed", exc_info=exc)
    return _error_page(
        state,
        503,
        "Easley could not read this app's status. Refresh and try again.",
    )


def _failure_status(code: str) -> int:
    if code == "not_creator":
        return 403
    if code in ("app_not_found", "operation_not_found"):
        return 404
    if code in ("staging_unavailable", "staged_source_unavailable", "recovery_required"):
        return 503
    if code == "limit_exceeded":
        return 413
    if code == "workspace_app_limit_reached":
        return 409
    if code in ("internal_error", "publication_pending"):
        return 500
    return 409


def _catalog_error(state, exc: Exception, *, name: str = "") -> HTMLResponse:
    code = getattr(exc, "code", "")
    if isinstance(exc, catalog.AppNotFound):
        return _error_page(state, 404, "App not found.")
    if isinstance(exc, catalog.NotCreator):
        return _error_page(state, 403, _CREATOR_ONLY)
    entry = _CATALOG_ERRORS.get(code)
    if entry is not None:
        status, message = entry
        if status >= 500:
            _LOG.error("dashboard: lifecycle action failed", exc_info=exc)
        return _error_page(state, status, message)
    message = str(exc)
    if isinstance(exc, catalog.CatalogError) and message:
        status = _failure_status(code)
        if status >= 500:
            _LOG.error("dashboard: lifecycle action failed", exc_info=exc)
        return _error_page(state, status, message)
    _LOG.error("dashboard: lifecycle action failed", exc_info=exc)
    return _error_page(
        state, 500, "Easley could not complete this action. Try again."
    )


def _collaboration_error(
    state, exc: Exception, *, name: str = ""
) -> HTMLResponse:
    code = getattr(exc, "code", "")
    if code == "lifecycle_busy":
        return _error_page(state, 409, _HISTORY_BUSY)
    if code in _COLLAB_STALE_CODES:
        return _error_page(state, 409, _HISTORY_STALE)
    if code == "not_creator":
        return _error_page(state, 403, _CREATOR_ONLY)
    return _catalog_error(state, exc, name=name)


async def _authenticated_form(
    state, request: Request, *, redirect_to: str
) -> tuple[Identity | None, dict[str, str] | None, Response | None]:
    identity = await run_in_threadpool(
        current_identity, state.database, state.config, request
    )
    if identity is None:
        return None, None, _redirect(redirect_to)
    try:
        form = await read_form(request)
    except InvalidForm:
        return None, None, _error_page(state, 400, "Bad request.")
    cookie = read_cookie(state.config, request, "easley_csrf")
    if not valid_csrf(identity, cookie, form.get("csrf", "")):
        return (
            None,
            None,
            _error_page(
                state, 403, "Invalid form. Reload the page and try again."
            ),
        )
    return identity, form, None


# ---------------------------------------------------------------------------
# Dashboard listing
# ---------------------------------------------------------------------------


def _dashboard_status(
    status: str,
    desired: str,
    availability: str,
    busy: bool,
    source_version: int,
    *,
    operation: dict[str, Any] | None,
    can_start: bool,
) -> tuple[str, str]:
    if status == catalog.STATE_DELETING:
        return "Deleting…", ""
    if status == catalog.STATE_STARTING:
        return "Starting…", ""
    if status == catalog.STATE_STOPPING:
        return "Stopping…", ""
    if busy:
        return "Working…", ""
    if status == catalog.STATE_FAILED and desired == catalog.DESIRED_DELETED:
        return (
            "Delete failed",
            "Easley could not finish removing this app. Choose Delete again to "
            "finish cleanup.",
        )
    if status == catalog.STATE_FAILED:
        return (
            "Action failed",
            "The last action on this app did not finish. You can try it again.",
        )
    if desired == catalog.DESIRED_STOPPED or status == catalog.STATE_STOPPED:
        return (
            "Stopped",
            "This app is stopped and unavailable. Its source and data are kept; "
            "start it to serve it again.",
        )
    if (
        operation is not None
        and operation["kind"] in (catalog.OPERATION_DEPLOY, catalog.OPERATION_RETRY)
        and operation.get("source_version") == source_version
    ):
        outcome = operation["state"]
        if outcome in (catalog.OPERATION_QUEUED, catalog.OPERATION_RUNNING):
            label = (
                "Verifying release…" if operation.get("stage") == "verify" else "Deploying…"
            )
            return label, "Refresh this page to check its progress."
        if outcome == catalog.OPERATION_FAILED:
            message = operation.get("detail") or "Easley could not deploy this release."
            if can_start:
                message += " Choose Start to try again."
            elif availability == "running":
                message += " The app creator can ask their AI assistant to retry the deployment."
            return "Deployment failed", message
    if availability == "running":
        return "Live", ""
    if source_version == 0:
        return "Awaiting deployment", ""
    if availability == "pending":
        return (
            "Building…",
            "Easley is working on this app. Refresh this page to check its "
            "progress.",
        )
    if availability == "failed":
        return (
            "Deployment failed",
            "The latest deployment failed. The creator can ask their AI Agent to "
            "check the deployment details.",
        )
    return (
        "Unavailable",
        "Easley is not serving this app because its current release could not be "
        "verified. Try starting it again.",
    )


def _dashboard_app_view(
    state, session, actor: catalog.Actor, app, creator_email: str
) -> AppView:
    data = _app_view(session, state.config, actor, app)
    status, message = _dashboard_status(
        app.state,
        app.desired,
        data["availability"],
        bool(data["busy"]),
        app.current_version,
        operation=data.get("operation"),
        can_start=bool(data["can_start"]),
    )
    preferred = data.get("preferred_url") or data.get("url", "")
    native = data.get("url", "")
    request_id = new_token()
    request_created_at = datetime.now(UTC)
    return AppView(
        id=data["app_id"],
        name=data["name"],
        url=preferred,
        native_url=native if preferred != native else "",
        creator_email=creator_email,
        updated_at=_parse_time(data.get("updated_at")),
        status=status,
        message=message,
        available=data["availability"] == "running",
        control_revision=int(data["control_revision"]),
        public=bool(data["public"]),
        can_manage=bool(data["can_manage"]),
        busy=bool(data["busy"]),
        can_start=bool(data["can_start"]),
        can_stop=bool(data["can_stop"]),
        can_delete=bool(data["can_delete"]),
        can_change_visibility=bool(data["can_change_visibility"]),
        source_version=int(data["source_version"]),
        active_version=int(data["active_version"]),
        team_editing=bool(data["team_editing"]),
        can_edit=bool(data["can_edit"]),
        can_change_team_editing=bool(data["can_change_team_editing"]),
        request_id=request_id,
        request_created_at=request_created_at,
    )


def _dashboard_apps(
    state, identity: Identity
) -> tuple[list[AppView], catalog.WorkspaceSummary | None]:
    actor = _actor(identity)
    try:
        with state.database.read() as session:
            rows = []
            cursor = ""
            for _ in range(50):
                previous = cursor
                page, cursor = _list_apps(session, actor, cursor, 100)
                rows.extend(page)
                if not cursor or cursor == previous:
                    break
            creator_ids = {row.creator_id for row in rows}
            emails = {}
            if creator_ids:
                emails = {
                    user.id: user.email
                    for user in session.scalars(
                        select(models.User).where(models.User.id.in_(creator_ids))
                    )
                }
            views = [
                _dashboard_app_view(
                    state, session, actor, row, emails.get(row.creator_id, "")
                )
                for row in rows
            ]
    except Exception:
        _LOG.error("dashboard: list apps failed", exc_info=True)
        return [], None
    try:
        summary = catalog.workspace_summary(
            state.database,
            actor,
            default_app_limit=state.config.workspace_app_limit,
        )
    except Exception:
        _LOG.error("dashboard: workspace summary failed", exc_info=True)
        summary = None
    views.sort(
        key=lambda view: (
            view.updated_at is None,
            -(view.updated_at.timestamp() if view.updated_at else 0.0),
            view.name,
        )
    )
    return views, summary


def _dashboard_quota(
    summary: catalog.WorkspaceSummary | None, views: list[AppView]
) -> WorkspaceQuota | None:
    if summary is None:
        return None
    quota = summary.app_quota
    out = WorkspaceQuota(
        plan=summary.plan,
        limit=quota.limit,
        used=quota.used,
        remaining=quota.remaining,
        at_limit=quota.limit > 0 and quota.used >= quota.limit,
        over_limit=quota.limit > 0 and quota.used > quota.limit,
        message=catalog.workspace_app_limit_message(quota.limit),
    )
    out.deletion_pending = any(
        view.status == "Deleting…" for view in views
    )
    return out


def _lifecycle_notice(request: Request) -> tuple[str, str]:
    query = request.query_params
    name = query.get("app", "")
    if not valid_app_name(name):
        return "", ""
    operation = query.get("lifecycle", "")
    if operation == "started":
        return f"Starting {name}. Refresh to check its progress.", "success"
    if operation == "stopped":
        return (
            f"Stopping {name}. It is unavailable to everyone with its link until "
            "you start it again. Its source and data are kept.",
            "success",
        )
    if operation == "deleted":
        return (
            f"Deleting {name}. Its source and data are being permanently removed.",
            "success",
        )
    if operation == "made-public":
        return (
            f"{name} is now public. Anyone with its link can open and use it.",
            "success",
        )
    if operation == "made-private":
        return (
            f"{name} is now private. Only signed-in members of your workspace can "
            "open it.",
            "success",
        )
    if operation == "stale":
        return (
            "That page was out of date. Reload the dashboard and try again.",
            "error",
        )
    if operation == "busy":
        return (
            f"An action is already in progress for {name}. Refresh to check its "
            "progress.",
            "error",
        )
    return "", ""


@router.api_route("/dashboard", methods=_READ)
def old_dashboard(request: Request) -> RedirectResponse:
    return _redirect_path(request, "/dashboard/")


@router.api_route("/dashboard/", methods=_READ)
def dashboard(request: Request) -> HTMLResponse:
    state = request.app.state
    identity = current_identity(state.database, state.config, request)
    if identity is None:
        return _redirect("/login?return_to=%2Fdashboard%2F")
    csrf, cookies = _session_csrf(state, request, identity)
    message, message_kind = _lifecycle_notice(request)
    apps, summary = _dashboard_apps(state, identity)
    quota = _dashboard_quota(summary, apps)
    data = HomeData(
        chrome=_signed_in_chrome(state, identity, csrf),
        csrf_token=csrf,
        email=identity.user.email,
        workspace_name=_workspace_name(identity.workspace),
        created_workspace=request.query_params.get("welcome") == "1",
        mcp_url=state.config.mcp_resource,
        apps=apps,
        message=message,
        message_kind=message_kind,
        is_admin=state.config.is_admin(identity.user.email),
        personal=_is_personal(identity.workspace),
        quota=quota,
        quota_unavailable=quota is None,
    )
    return _attach_cookies(_page(request, "home", data), cookies)


# ---------------------------------------------------------------------------
# Creator lifecycle, visibility and team editing
# ---------------------------------------------------------------------------


def _lifecycle_redirect(action: str, name: str) -> str:
    code = {
        catalog.OPERATION_START: "started",
        catalog.OPERATION_STOP: "stopped",
        catalog.OPERATION_DELETE: "deleted",
    }.get(action, "")
    return "/dashboard/?" + urlencode([("app", name), ("lifecycle", code)])


def _visibility_redirect(name: str, public: bool) -> str:
    code = "made-public" if public else "made-private"
    return "/dashboard/?" + urlencode([("app", name), ("lifecycle", code)])


def _respond_lifecycle(
    request: Request, target: str
) -> Response:
    if (request.headers.get("hx-request") or "").strip().lower() == "true":
        return Response(
            status_code=204,
            headers={**_SECURE_HEADERS, "HX-Redirect": target},
        )
    return _redirect(target)


async def _start_stop(request: Request, action: str) -> Response:
    state = request.app.state
    identity, post, error = await _authenticated_form(
        state, request, redirect_to="/dashboard/"
    )
    if error is not None:
        return error
    parsed, form_error = _lifecycle_form(
        state, request.path_params["app_id"], post
    )
    if form_error is not None:
        return form_error
    actor = _actor(identity)
    try:
        app = await run_in_threadpool(
            _read_app, state, actor, parsed.app_id
        )
    except Exception as exc:
        return _app_read_error(state, exc)
    if not _can_manage(actor, app):
        return _error_page(state, 403, _CREATOR_ONLY)
    try:
        await run_in_threadpool(
            catalog.begin_lifecycle,
            state.database,
            actor,
            app.id,
            action,
            parsed.revision,
            parsed.request_id,
            parsed.created_at,
        )
    except Exception as exc:
        return _catalog_error(state, exc, name=app.name)
    return _respond_lifecycle(request, _lifecycle_redirect(action, app.name))


@router.post("/apps/{app_id}/start")
async def app_start(request: Request) -> Response:
    return await _start_stop(request, catalog.OPERATION_START)


@router.post("/apps/{app_id}/stop")
async def app_stop(request: Request) -> Response:
    return await _start_stop(request, catalog.OPERATION_STOP)


@router.post("/apps/{app_id}/make-public")
async def app_make_public(request: Request) -> Response:
    return await _visibility(request, True)


@router.post("/apps/{app_id}/make-private")
async def app_make_private(request: Request) -> Response:
    return await _visibility(request, False)


async def _visibility(request: Request, public: bool) -> Response:
    state = request.app.state
    identity, post, error = await _authenticated_form(
        state, request, redirect_to="/dashboard/"
    )
    if error is not None:
        return error
    parsed, form_error = _lifecycle_form(
        state, request.path_params["app_id"], post
    )
    if form_error is not None:
        return form_error
    actor = _actor(identity)
    try:
        app = await run_in_threadpool(_read_app, state, actor, parsed.app_id)
    except Exception as exc:
        return _app_read_error(state, exc)
    if not _can_manage(actor, app):
        return _error_page(state, 403, _CREATOR_ONLY)
    wanted = "public" if public else "private"
    if post.get("confirm") != wanted:
        return _error_page(state, 409, _STALE_FORM)
    try:
        await run_in_threadpool(
            catalog.set_visibility,
            state.database,
            actor,
            app.id,
            parsed.revision,
            public,
        )
    except Exception as exc:
        return _catalog_error(state, exc, name=app.name)
    return _respond_lifecycle(
        request, _visibility_redirect(app.name, public)
    )


@router.post("/apps/{app_id}/delete")
async def app_delete(request: Request) -> Response:
    state = request.app.state
    identity, post, error = await _authenticated_form(
        state, request, redirect_to="/dashboard/"
    )
    if error is not None:
        return error
    parsed, form_error = _lifecycle_form(
        state, request.path_params["app_id"], post
    )
    if form_error is not None:
        return form_error
    actor = _actor(identity)
    try:
        app = await run_in_threadpool(_read_app, state, actor, parsed.app_id)
    except Exception as exc:
        return _app_read_error(state, exc)
    if not _can_manage(actor, app):
        return _error_page(state, 403, _CREATOR_ONLY)
    if post.get("confirm") != "delete":
        if parsed.revision != app.control_revision or app.busy:
            return _error_page(state, 409, _STALE_FORM)
        request_id = new_token()
        csrf = read_cookie(state.config, request, "easley_csrf")
        data = DeleteConfirmData(
            chrome=_signed_in_chrome(state, identity, csrf),
            csrf_token=csrf,
            app_id=app.id,
            name=app.name,
            revision=app.control_revision,
            request_id=request_id,
            request_created_at=datetime.now(UTC),
        )
        return _page(request, "delete_confirm", data)
    try:
        await run_in_threadpool(
            catalog.begin_lifecycle,
            state.database,
            actor,
            app.id,
            catalog.OPERATION_DELETE,
            parsed.revision,
            parsed.request_id,
            parsed.created_at,
        )
    except Exception as exc:
        return _catalog_error(state, exc, name=app.name)
    return _respond_lifecycle(
        request, _lifecycle_redirect(catalog.OPERATION_DELETE, app.name)
    )


@router.post("/apps/{app_id}/team-editing")
async def app_team_editing(request: Request) -> Response:
    state = request.app.state
    identity, post, error = await _authenticated_form(
        state, request, redirect_to="/dashboard/"
    )
    if error is not None:
        return error
    app_id = (request.path_params["app_id"] or "").strip()
    if not _valid_app_id(app_id):
        return _error_page(state, 409, _STALE_FORM)
    try:
        revision = int((post.get("control_revision") or "").strip())
    except ValueError:
        return _error_page(state, 409, _STALE_FORM)
    if revision < 0:
        return _error_page(state, 409, _STALE_FORM)
    direction = (post.get("enabled") or "").strip()
    if direction not in ("true", "false"):
        return _error_page(state, 409, _STALE_FORM)
    enabled = direction == "true"
    actor = _actor(identity)
    try:
        app = await run_in_threadpool(_read_app, state, actor, app_id)
    except Exception as exc:
        return _app_read_error(state, exc)
    if not _can_manage(actor, app):
        return _error_page(state, 403, _CREATOR_ONLY)
    if app.busy:
        return _error_page(state, 409, _HISTORY_BUSY)
    if app.deleting:
        return _error_page(state, 403, _CREATOR_ONLY)
    try:
        await run_in_threadpool(
            catalog.set_team_editing,
            state.database,
            actor,
            app.id,
            revision,
            enabled,
        )
    except Exception as exc:
        return _collaboration_error(state, exc, name=app.name)
    direction_code = "enabled" if enabled else "disabled"
    target = (
        f"/apps/{quote(app.id, safe='')}/history?team_editing={direction_code}"
    )
    return _respond_lifecycle(request, target)


# ---------------------------------------------------------------------------
# Source history and restore
# ---------------------------------------------------------------------------


def _history_query(
    state, request: Request
) -> tuple[tuple[int, int] | None, HTMLResponse | None]:
    before = 0
    raw_before = (request.query_params.get("before_version") or "").strip()
    if raw_before:
        try:
            before = int(raw_before)
        except ValueError:
            return None, _error_page(state, 400, "That history page is not valid.")
        if before <= 0:
            return None, _error_page(state, 400, "That history page is not valid.")
    limit = _DEFAULT_HISTORY_LIMIT
    raw_limit = (request.query_params.get("limit") or "").strip()
    if raw_limit:
        try:
            limit = int(raw_limit)
        except ValueError:
            return None, _error_page(state, 400, "That history page is not valid.")
        if limit < 1 or limit > _MAX_HISTORY_LIMIT:
            return None, _error_page(state, 400, "That history page is not valid.")
    return (before, limit), None


def _history_older_url(app_id: str, next_version: int, limit: int) -> str:
    if next_version <= 0:
        return ""
    query = [("before_version", str(next_version))]
    if limit != _DEFAULT_HISTORY_LIMIT:
        query.append(("limit", str(limit)))
    return f"/apps/{quote(app_id, safe='')}/history?{urlencode(query)}"


def _restore_target(
    state, request: Request, app: catalog.App, actor: catalog.Actor
) -> tuple[int | None, HTMLResponse | None]:
    raw = (request.query_params.get("restore") or "").strip()
    if not raw:
        return 0, None
    try:
        version = int(raw)
    except ValueError:
        return None, _error_page(
            state, 400, "Choose a source revision to restore."
        )
    if version <= 0:
        return None, _error_page(
            state, 400, "Choose a source revision to restore."
        )
    if not _can_edit(actor, app):
        return None, _error_page(state, 403, _SOURCE_EDIT_DENIED)
    return version, None


def _history_notice(
    request: Request, app: catalog.App, page
) -> str:
    query = request.query_params
    direction = query.get("team_editing", "")
    name = app.name
    if direction == "enabled" and app.team_editing:
        return (
            f"Team editing is on for {name}. Current workspace members can change "
            "its source."
        )
    if direction == "disabled" and not app.team_editing:
        return (
            f"Team editing is off for {name}. Only its creator can change its "
            "source."
        )
    raw = (query.get("restored") or "").strip()
    if not raw:
        return ""
    try:
        version = int(raw)
    except ValueError:
        return ""
    if version <= 0 or page is None:
        return ""
    verified = any(
        revision.version == version and revision.restored_from_version > 0
        for revision in page.revisions
    )
    if not verified:
        return ""
    message = (
        f"Source version {version} was accepted from a restore. Saved data, "
        "secrets and external effects were not restored."
    )
    if app.desired == catalog.DESIRED_STOPPED or app.state == catalog.STATE_STOPPED:
        message += (
            f" {name} is still stopped; start it when you want to serve the "
            "restored source."
        )
    return message


@router.api_route("/apps/{app_id}/history/", methods=_READ)
def old_app_history(request: Request) -> RedirectResponse:
    return _redirect_path(request, f"/apps/{request.path_params['app_id']}/history")


@router.api_route("/apps/{app_id}/history", methods=_READ)
def app_history(request: Request) -> HTMLResponse:
    state = request.app.state
    identity = current_identity(state.database, state.config, request)
    if identity is None:
        return _redirect("/dashboard/")
    app_id = (request.path_params["app_id"] or "").strip()
    if not _valid_app_id(app_id):
        return _error_page(state, 404, "App not found.")
    actor = _actor(identity)
    try:
        app = _read_app(state, actor, app_id)
    except Exception as exc:
        return _app_read_error(state, exc, history=True)
    history_query, error = _history_query(state, request)
    if error is not None:
        return error
    before, limit = history_query
    hosting = getattr(state, "hosting", None)
    if hosting is None:
        return _error_page(
            state,
            503,
            "Easley could not read this app's source history. Try again.",
        )
    try:
        page = hosting.history.history(
            actor, app.id, before_version=before, limit=limit
        )
    except SubmissionError as exc:
        if exc.code == "not_creator":
            return _error_page(state, 403, _HISTORY_DENIED)
        return _collaboration_error(state, exc, name=app.name)
    except Exception as exc:
        _LOG.error("dashboard: read app history failed", exc_info=exc)
        return _error_page(
            state,
            503,
            "Easley could not read this app's source history. Try again.",
        )
    restore_target, error = _restore_target(state, request, app, actor)
    if error is not None:
        return error
    csrf, cookies = _session_csrf(state, request, identity)
    with state.database.read() as session:
        projected = _app_view(session, state.config, actor, app)
    app_url = projected.get("preferred_url") or projected.get("url", "")
    data = HistoryData(
        chrome=_signed_in_chrome(state, identity, csrf),
        csrf_token=csrf,
        app_id=app.id,
        name=app.name,
        app_url=app_url,
        source_version=app.current_version,
        active_version=app.active_version,
        available=projected.get("availability") == "running",
        team_editing=bool(app.team_editing),
        can_edit=_can_edit(actor, app),
        can_change_team_editing=_can_manage(actor, app)
        and not app.busy
        and not app.deleting,
        control_revision=app.control_revision,
        busy=app.busy,
        message=_history_notice(request, app, page),
    )
    data.next_before_version = page.next_before_version
    data.older_url = _history_older_url(
        app.id, page.next_before_version, limit
    )
    data.revisions = [
        RevisionView(
            version=revision.version,
            commit=revision.commit,
            author_email=revision.author_email,
            created_at=revision.created_at,
            summary=revision.summary,
            is_current=revision.is_current,
            is_active=revision.is_active,
            restored_from_version=revision.restored_from_version,
        )
        for revision in page.revisions
    ]
    data.empty = not data.revisions
    if restore_target:
        data.restore = RestoreConfirmData(
            version=restore_target,
            base_version=app.current_version,
            request_id=new_token(),
            request_created_at=datetime.now(UTC),
        )
    return _attach_cookies(_page(request, "history", data), cookies)


@router.post("/apps/{app_id}/restore")
async def app_restore(request: Request) -> Response:
    state = request.app.state
    identity, post, error = await _authenticated_form(
        state, request, redirect_to="/dashboard/"
    )
    if error is not None:
        return error
    parsed, form_error = _restore_form(
        state, request.path_params["app_id"], post
    )
    if form_error is not None:
        return form_error
    actor = _actor(identity)
    try:
        app = await run_in_threadpool(
            _read_app, state, actor, parsed.app_id
        )
    except Exception as exc:
        return _app_read_error(state, exc, history=True)
    if not _can_edit(actor, app):
        return _error_page(state, 403, _SOURCE_EDIT_DENIED)
    hosting = getattr(state, "hosting", None)
    if hosting is None:
        return _error_page(
            state,
            503,
            "Easley could not change this app's source. Try again.",
        )
    try:
        result = await run_in_threadpool(
            hosting.restore,
            actor,
            app.id,
            parsed.version,
            parsed.base_version,
            parsed.request_id,
            parsed.created_at,
        )
    except SubmissionError as exc:
        return _collaboration_error(state, exc, name=app.name)
    except Exception as exc:
        _LOG.error("dashboard: restore app source failed", exc_info=exc)
        return _error_page(
            state, 500, "Easley could not complete this action. Try again."
        )
    version = parsed.version
    if result is not None and result.version > 0:
        version = result.version
    target = f"/apps/{quote(app.id, safe='')}/history?restored={version}"
    return _respond_lifecycle(request, target)


# ---------------------------------------------------------------------------
# Connect guide
# ---------------------------------------------------------------------------


@router.api_route("/connect/", methods=_READ)
def old_connect(request: Request) -> RedirectResponse:
    return _redirect_path(request, "/connect")


@router.api_route("/connect", methods=_READ)
def connect(request: Request) -> HTMLResponse:
    state = request.app.state
    cookies: list[str] = []
    chrome = PageChrome()
    try:
        identity = current_identity(state.database, state.config, request)
    except SQLAlchemyError:
        _LOG.error("dashboard: connect session lookup failed")
        identity = None
    if identity is not None:
        csrf, cookies = _session_csrf(state, request, identity)
        chrome = _signed_in_chrome(state, identity, csrf)
    tool = request.query_params.get("tool", "")
    if tool not in _CONNECT_TOOLS:
        tool = ""
    data = ConnectData(
        chrome=chrome,
        mcp_url=state.config.mcp_resource,
        server_hostname=urlsplit(state.config.base_url).hostname or "",
        tool=tool,
        signup_enabled=state.config.public_signup_enabled,
    )
    return _attach_cookies(_page(request, "connect", data), cookies)


@router.post("/connect/sign-out")
async def connect_sign_out(request: Request) -> Response:
    state = request.app.state
    identity = await run_in_threadpool(
        current_identity, state.database, state.config, request
    )
    if identity is None:
        return _redirect("/connect")
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(state, 400, "Bad request.")
    cookie = read_cookie(state.config, request, "easley_csrf")
    if not valid_csrf(identity, cookie, form.get("csrf", "")):
        _LOG.warning("dashboard: connect sign-out rejected invalid CSRF")
        return _error_page(
            state, 403, "Invalid form. Reload and try again."
        )
    try:
        await run_in_threadpool(
            login.sign_out, state.database, read_cookie(state.config, request, "easley_session"),
        )
    except SQLAlchemyError:
        _LOG.error("dashboard: connect sign-out failed")
        data = ConnectionRecoveryData(
            chrome=PageChrome(title="Connection interrupted — Easley"),
            title="Easley could not complete this connection.",
            message=(
                "No access was granted. Return to the client that started this "
                "connection and choose Connect again. If it keeps happening, use "
                "the connection guide."
            ),
        )
        return _page(request, "connection_recovery", data, status=500)
    response = _redirect("/connect")
    _clear_cookie(state.config, response, "easley_session")
    _clear_cookie(state.config, response, "easley_csrf")
    _clear_signup_cookies(state.config, response)
    _LOG.info("dashboard: connect sign-out deleted this browser session")
    return response


# ---------------------------------------------------------------------------
# Workspace members and invitations
# ---------------------------------------------------------------------------


def _parse_db_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        value = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return None
    return value.astimezone(UTC)


def _workspace_members(
    state,
    workspace: models.Workspace,
    after: str,
    now: datetime,
) -> tuple[list[WorkspaceMember], bool, str, str, str, str]:
    with state.database.read() as session:
        policy = workspace_policy.get_policy(session, workspace)
        scope = policy.scope
        join_mode = policy.join_mode
        admitted_domain = policy.admitted_domain or ""
        user_rows = list(
            session.execute(
                select(models.User.email, models.User.created_at)
                .where(models.User.workspace_id == workspace.id, active_member_condition(models.User.id))
                .order_by(models.User.email)
            )
        )
        invite_statement = (
            select(models.BetaInvite, models.InviteMetadata)
            .outerjoin(
                models.InviteMetadata,
                models.InviteMetadata.token_hash
                == models.BetaInvite.token_hash,
            )
            .where(
                models.BetaInvite.workspace_id == workspace.id,
                models.BetaInvite.consumed_at.is_(None),
            )
        )
        invite_rows = [
            (invite, meta)
            for invite, meta in session.execute(invite_statement).all()
            if invite_is_live(session, invite, workspace, now, policy=policy)
        ]
    joined = {email.lower() for email, _ in user_rows}
    # (sort key, email, label, pending, created, expires, inviter)
    members: list[tuple[str, str, str, bool, str, str | None, int]] = [
        (email, email, "", False, created_at, None, 0)
        for email, created_at in user_rows
    ]
    for invite, meta in invite_rows:
        email = invite.email or ""
        cursor = email
        if not email or email.lower() in joined:
            cursor = "~" + (
                meta.id
                if meta is not None and meta.id
                else invite.token_hash[:16]
            )
        members.append(
            (
                cursor, email, "" if email else "Invite link", True,
                invite.created_at, invite.expires_at, invite.actor_user_id,
            )
        )
    members.sort(key=lambda item: item[0])
    rows = [item for item in members if item[0] > after]
    next_after = ""
    if len(rows) > _MEMBER_PAGE_SIZE:
        rows = rows[:_MEMBER_PAGE_SIZE]
        next_after = rows[-1][0]
    return (
        [
            WorkspaceMember(
                email=email,
                pending=pending,
                created_at=_parse_db_time(created),
                expires_at=_parse_db_time(expires),
                label=label,
                inviter_id=inviter_id,
            )
            for _key, email, label, pending, created, expires, inviter_id in rows
        ],
        bool(invite_rows),
        next_after,
        scope,
        join_mode,
        admitted_domain,
    )


def _render_members(
    state,
    request: Request,
    identity: Identity,
    *,
    status: int = 200,
    notice: str = "",
    message: str = "",
    invite_email: str = "",
    after: str = "",
) -> HTMLResponse:
    now = datetime.now(UTC)
    workspace = identity.workspace
    try:
        with state.database.read() as session:
            usage = member_usage(
                session, workspace, now, state.config.workspace_member_limit
            )
    except SQLAlchemyError:
        _LOG.error("dashboard: workspace member usage failed")
        return _error_page(
            state,
            500,
            "Easley could not load the workspace members. Try again.",
        )
    try:
        (
            members, has_pending_invitations, next_after, scope, join_mode, admitted_domain,
        ) = _workspace_members(state, workspace, after, now)
    except SQLAlchemyError:
        _LOG.error("dashboard: workspace member listing failed")
        return _error_page(
            state,
            500,
            "Easley could not load the workspace members. Try again.",
        )
    csrf, cookies = _session_csrf(state, request, identity)
    data = WorkspaceMembersData(
        chrome=_signed_in_chrome(state, identity, csrf),
        csrf_token=csrf,
        workspace_name=_workspace_name(workspace),
        personal=_is_personal(workspace),
        is_owner=_is_owner(identity),
        viewer_id=identity.user.id,
        members=members,
        member_count=usage.members,
        pending_count=usage.pending,
        has_pending_invitations=has_pending_invitations,
        limit=usage.limit,
        remaining=usage.remaining,
        at_limit=usage.remaining <= 0,
        notice=notice,
        error=message,
        invite_email=invite_email,
        after=after,
        next_after=next_after,
        scope=scope,
        join_mode=join_mode,
        admitted_domain=admitted_domain,
    )
    return _attach_cookies(
        _page(request, "workspace_members", data, status=status), cookies
    )


async def _members_page(
    state, request: Request, identity: Identity, **kwargs
) -> HTMLResponse:
    return await run_in_threadpool(
        _render_members, state, request, identity, **kwargs
    )


@router.api_route("/workspace/members/", methods=_READ)
def old_workspace_members(request: Request) -> RedirectResponse:
    return _redirect_path(request, "/workspace/members")


@router.api_route("/workspace/members", methods=_READ)
def workspace_members(request: Request) -> HTMLResponse:
    state = request.app.state
    identity = current_identity(state.database, state.config, request)
    if identity is None:
        return _redirect("/login?return_to=%2Fworkspace%2Fmembers")
    notice = ""
    code = request.query_params.get("notice", "")
    if code == "invited":
        notice = "Invitation sent. The link expires after seven days."
    elif code == "resent":
        notice = "Invitation sent again. The previous link no longer works."
    elif code == "revoked":
        notice = "Invitation canceled."
    after = (request.query_params.get("after") or "").strip()
    if after:
        if after.startswith("~"):
            if (
                len(after) < 2
                or len(after) > 96
                or not all(
                    char.isalnum() or char in "-_" for char in after[1:]
                )
            ):
                return _error_page(state, 400, "That member page is not valid.")
        else:
            try:
                after = invites.normalize_invite_email(after)
            except InvalidEmail:
                return _error_page(state, 400, "That member page is not valid.")
    return _render_members(state, request, identity, notice=notice, after=after)


def _member_limit_message(err: MemberLimitReached) -> str:
    return (
        f"This workspace has reached its member limit of {err.limit}."
    )


def _invite_error(exc: Exception) -> tuple[int, str]:
    if isinstance(exc, InvalidEmail):
        return 422, "Enter a valid email address."
    if isinstance(exc, MemberLimitReached):
        return 409, _member_limit_message(exc)
    if isinstance(exc, MembershipConflict):
        return 409, "That email already belongs to another workspace."
    if isinstance(exc, invites.NotWorkspaceMember):
        return 403, str(exc)
    if isinstance(exc, invites.InviteDomainMismatch):
        return 422, "Enter an email address from this workspace’s allowed domain."
    if isinstance(exc, invites.InviteUnavailable):
        return 409, "That address cannot be invited or already has a pending invitation."
    return 500, ""


async def _form_or_error(
    state, request: Request
) -> tuple[dict[str, str] | None, Response | None]:
    try:
        return await read_form(request, _SMALL_FORM), None
    except InvalidForm:
        return None, _error_page(state, 400, "Bad request.")


@router.post("/workspace/invites")
async def workspace_invite_create(request: Request) -> Response:
    state = request.app.state
    identity = await run_in_threadpool(
        current_identity, state.database, state.config, request
    )
    if identity is None:
        return _error_page(state, 401, "Sign in to continue.")
    form, error = await _form_or_error(state, request)
    if error is not None:
        return error
    cookie = read_cookie(state.config, request, "easley_csrf")
    if not valid_csrf(identity, cookie, form.get("csrf", "")):
        return _error_page(
            state, 403, "Invalid form. Reload the page and try again."
        )
    raw_email = (form.get("email") or "").strip()
    try:
        email = invites.normalize_invite_email(raw_email)
    except InvalidEmail:
        return await _members_page(
            state,
            request,
            identity,
            status=422,
            message="Enter a valid email address.",
            invite_email=raw_email,
        )
    if not state.email_limit.allow(email):
        return await _members_page(
            state,
            request,
            identity,
            status=429,
            message="Too many invitations for this address. Try again later.",
            invite_email=email,
        )
    try:
        invite = await run_in_threadpool(
            invites.create_workspace_invite,
            state.database,
            identity.user.id,
            identity.workspace.id,
            email,
            member_limit=state.config.workspace_member_limit,
            session_id=identity.session.id,
        )
    except Exception as exc:
        status_code, message = _invite_error(exc)
        if isinstance(exc, MemberLimitReached):
            message += (
                " Check its members and pending invitations before inviting "
                "someone new."
            )
        if status_code >= 500:
            _LOG.error("dashboard: create workspace invitation failed", exc_info=exc)
            return _error_page(
                state,
                500,
                "Easley could not create the invitation. Try again.",
            )
        return await _members_page(
            state,
            request,
            identity,
            status=status_code,
            message=message,
            invite_email=raw_email,
        )
    name = _workspace_name(identity.workspace)
    link = f"{state.config.base_url}/invite/{invite.token}"
    body = (
        f"{identity.user.email} invited you to join the Easley workspace “{name}”.\n\n"
        f"Open this link to create your account:\n{link}\n\n"
        f"This invitation is for {email}. Accepting it adds your account to "
        f"“{name}”; during the beta, an email address belongs to one Easley "
        "workspace.\n\nThe link expires in 7 days and can be used once."
    )
    try:
        await run_in_threadpool(
            state.sender, Message(email, "Your Easley invitation", body)
        )
    except Exception:
        _LOG.error("dashboard: send workspace invitation failed")
        return await _members_page(
            state,
            request,
            identity,
            status=502,
            message=(
                "The invitation is reserved, but Easley could not send the email. "
                "Send the invitation again."
            ),
            invite_email=email,
        )
    return _redirect("/workspace/members?notice=invited#members")


@router.post("/workspace/invites/revoke")
async def workspace_invite_revoke(request: Request) -> Response:
    state = request.app.state
    identity = await run_in_threadpool(
        current_identity, state.database, state.config, request
    )
    if identity is None:
        return _error_page(state, 401, "Sign in to continue.")
    form, error = await _form_or_error(state, request)
    if error is not None:
        return error
    cookie = read_cookie(state.config, request, "easley_csrf")
    if not valid_csrf(identity, cookie, form.get("csrf", "")):
        return _error_page(
            state, 403, "Invalid form. Reload the page and try again."
        )
    email = (form.get("email") or "").strip()
    try:
        await run_in_threadpool(
            invites.revoke_workspace_invite,
            state.database,
            identity.user.id,
            identity.workspace.id,
            email,
            session_id=identity.session.id,
        )
    except Exception as exc:
        status_code, message = _invite_error(exc)
        if isinstance(exc, invites.InviteUnavailable):
            status_code = 409
            message = "No pending invitation was found for that email."
        if status_code >= 500:
            _LOG.error("dashboard: revoke workspace invitation failed", exc_info=exc)
            return _error_page(
                state,
                500,
                "Easley could not cancel the invitation. Try again.",
            )
        return await _members_page(
            state,
            request,
            identity,
            status=status_code,
            message=message,
        )
    return _redirect("/workspace/members?notice=revoked#members")


__all__ = ["router"]
