"""Operator-only HTML routes for workspace administration.

Every handler first requires a live control session whose email is listed in
``ADMIN_EMAILS``. Unsafe requests additionally compare the submitted CSRF proof
with both the browser cookie and the stored session hash. Workspace limit writes
recheck the same session and the submitted revision inside their transaction.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .. import membership, workspace_policy
from ..audit import AUDIT_OUTCOMES, AUDIT_SOURCES, AuditFilter
from ..identity import credentials, invites
from ..identity import signup as signup_service
from ..identity.admin import InvalidAdminEmail
from ..identity.credentials import Identity, is_active, valid_csrf
from ..identity.http import (
    InvalidForm,
    csrf_for_session,
    current_identity,
    read_cookie,
    read_form,
)
from ..identity.signup import (
    HostUnavailable,
    InvalidEmail,
    MemberLimitReached,
    MembershipConflict,
    WorkspaceNameInvalid,
    WorkspaceNameUnavailable,
    normalize_email,
)
from ..mail import Message
from ..maintenance import workspaces
from ..store import models
from ..workspace_policy import PolicyConflict, PolicyError
from .audit_view import (
    audit_entries,
    audit_export,
    audit_url,
    parse_audit_cursor,
    parse_audit_filters,
    parse_audit_format,
)
from .context import (
    AdminData,
    AdminInvitation,
    AdminMemberRemoveData,
    AdminMemberRemoveRecipient,
    AdminWorkspace,
    AdminWorkspaceApp,
    AdminWorkspaceData,
    AdminWorkspaceMember,
    AuditFilterView,
    PageChrome,
    access_mode_label,
)
from .context import day_time

router = APIRouter()
_LOG = logging.getLogger(__name__)

_AUDIT_OUTCOME_OPTIONS = tuple(sorted(AUDIT_OUTCOMES))
_AUDIT_SOURCE_OPTIONS = tuple(sorted(AUDIT_SOURCES))
_READ = ["GET", "HEAD"]
_HEADERS = {
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
_DIGITS = re.compile(r"[0-9]+")
_SIGNED = re.compile(r"[+-]?[0-9]+")
_APP_ID = re.compile(r"[a-z0-9_-]{4,64}")
_POSITIVE = re.compile(r"[+]?[0-9]+")


def _error_page(request: Request, status: int, message: str) -> HTMLResponse:
    state = request.app.state
    return HTMLResponse(
        state.renderer.error(message, state.config.base_url),
        status_code=status,
        headers=_HEADERS,
    )


def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303, headers=_HEADERS)


def _permanent_redirect(request: Request, path: str) -> RedirectResponse:
    if request.url.query:
        path += "?" + request.url.query
    return RedirectResponse(path, status_code=308, headers=_HEADERS)


def _admin_identity(request: Request) -> Identity | None:
    state = request.app.state
    return current_identity(state.database, state.config, request)


def _get_guard(request: Request) -> tuple[Identity | None, Response | None]:
    identity = _admin_identity(request)
    if identity is None:
        return None, _redirect("/admin/login")
    if not request.app.state.config.is_admin(identity.user.email):
        return None, _error_page(
            request, 403, "You do not have access to Easley admin."
        )
    return identity, None


def _post_guard(request: Request) -> tuple[Identity | None, Response | None]:
    identity = _admin_identity(request)
    if identity is None:
        return None, _error_page(request, 401, "Sign in to continue.")
    if not request.app.state.config.is_admin(identity.user.email):
        return None, _error_page(
            request, 403, "You do not have access to Easley admin."
        )
    return identity, None


def _csrf_ok(request: Request, identity: Identity, form: dict[str, str]) -> bool:
    config = request.app.state.config
    return valid_csrf(
        identity,
        read_cookie(config, request, "easley_csrf"),
        form.get("csrf", ""),
    )


def _csrf_rejected(request: Request) -> HTMLResponse:
    return _error_page(
        request, 403, "Invalid form. Reload the page and try again."
    )


def _parse_digits(raw: str) -> int | None:
    if raw == "" or _DIGITS.fullmatch(raw) is None:
        return None
    return int(raw)


def _parse_signed(raw: str) -> int | None:
    if raw == "" or _SIGNED.fullmatch(raw) is None:
        return None
    return int(raw)


def _limit_override(values: dict[str, str], name: str) -> tuple[int, bool]:
    raw = values.get(name)
    if raw is None:
        return 0, False
    raw = raw.strip()
    if raw == "":
        return 0, True
    if _POSITIVE.fullmatch(raw) is None:
        return 0, False
    value = int(raw)
    return value, value > 0


def _workspace_page_headers(
    csrf: str, identity: Identity
) -> PageChrome:
    return PageChrome(
        account_email=identity.user.email,
        account_is_admin=True,
        account_csrf_token=csrf,
        signed_in=True,
    )


def _apply_body(response: HTMLResponse, body: str) -> HTMLResponse:
    response.body = response.render(body)
    response.headers["Content-Length"] = str(len(response.body))
    return response


def _bool_value(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "on", "yes"}


def _access_selection(values: dict[str, str]) -> tuple[str, str]:
    mode = (values.get("join_mode") or "email").strip().lower()
    domain = (
        values.get("admitted_domain")
        or values.get("domain")
        or ""
    ).strip().lower()
    return mode, domain


def _admin_invitations(
    session, workspace_id: int, now: datetime
) -> list[AdminInvitation]:
    rows = session.execute(
        select(models.BetaInvite, models.InviteMetadata)
        .outerjoin(
            models.InviteMetadata,
            models.InviteMetadata.token_hash == models.BetaInvite.token_hash,
        )
        .where(models.BetaInvite.workspace_id == workspace_id)
        .order_by(models.BetaInvite.created_at.desc())
        .limit(100)
    ).all()
    result: list[AdminInvitation] = []
    for invite, meta in rows:
        if meta is None and invite.consumed_at is not None:
            continue
        if meta is not None and meta.revoked_at:
            status = "Revoked"
        elif invite.consumed_at:
            status = "Used"
        elif not is_active(invite.expires_at, now):
            status = "Expired"
        else:
            status = "Active"
        result.append(
            AdminInvitation(
                id=meta.id if meta is not None else "",
                email=invite.email or "",
                delivery_email=(meta.delivery_email or "") if meta is not None else "",
                issuer=meta.issuer if meta is not None else "",
                status=status,
                created_at=workspaces.parse_timestamp(invite.created_at),
                expires_at=workspaces.parse_timestamp(invite.expires_at),
            )
        )
    return result


@router.get("/admin/workspaces/{workspace_id}/audit/export")
def export_workspace_audit(request: Request, workspace_id: str) -> Response:
    identity, denied = _get_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    parsed = _parse_digits(workspace_id)
    if parsed is None or parsed < 1:
        return _admin_read_error(request)
    try:
        filters = parse_audit_filters(request.query_params)
    except ValueError:
        return _error_page(request, 400, "That audit filter is not valid.")
    try:
        before = parse_audit_cursor(request.query_params, "before")
    except ValueError:
        return _error_page(request, 400, "That audit cursor is invalid.")
    try:
        export_format = parse_audit_format(request.query_params)
    except ValueError:
        return _error_page(request, 400, "That audit download format is not valid.")
    state = request.app.state
    with state.database.read() as session:
        token = read_cookie(state.config, request, "easley_session")
        current = credentials.control_session(session, token, credentials.utcnow())
        if current is None or current.user.id != identity.user.id:
            return _redirect("/admin/login")
        if not state.config.is_admin(current.user.email):
            return _error_page(
                request, 403, "You do not have access to Easley admin."
            )
        workspace = session.get(models.Workspace, parsed)
        if workspace is None or workspace_policy.get_policy(session, workspace).scope == "operator":
            return _admin_read_error(request)
        return audit_export(
            session,
            parsed,
            before,
            f"/admin/workspaces/{parsed}/audit/export",
            filters=filters,
            export_format=export_format,
        )


def _workspace_page_links(
    workspace_id: int,
    *,
    after: str,
    next_after: str,
    member_after: str,
    next_member_after: str,
    history_before: int,
    history_next_before: int,
    filters: AuditFilter,
) -> dict[str, object]:
    path = f"/admin/workspaces/{workspace_id}"
    filter_values = filters.as_params()
    other_cursors = {key: value for key, value in (
        ("after", after), ("member_after", member_after),
    ) if value}
    page_params = {**other_cursors, **filter_values}
    if history_before:
        page_params["history_before"] = str(history_before)

    def page_link(fragment: str, **cursors: str) -> str:
        return audit_url(path, {**page_params, **cursors}, fragment=fragment)

    export_path = f"{path}/audit/export"
    return {
        "audit_filters": AuditFilterView.from_params(filter_values),
        "audit_form_action": f"{path}#workspace-history",
        "audit_clear_url": audit_url(path, other_cursors, fragment="workspace-history"),
        "audit_export_json_url": audit_url(export_path, {**filter_values, "format": "json"}),
        "audit_export_csv_url": audit_url(export_path, {**filter_values, "format": "csv"}),
        "audit_hidden_fields": list(other_cursors.items()),
        "audit_outcome_options": _AUDIT_OUTCOME_OPTIONS,
        "audit_source_options": _AUDIT_SOURCE_OPTIONS,
        "history_newest_url": page_link("workspace-history", history_before=""),
        "history_older_url": (
            page_link("workspace-history", history_before=str(history_next_before))
            if history_next_before
            else ""
        ),
        "apps_first_url": page_link("workspace-apps", after=""),
        "apps_more_url": page_link("workspace-apps", after=next_after),
        "members_first_url": page_link("workspace-invitations", member_after=""),
        "members_more_url": page_link("workspace-invitations", member_after=next_member_after),
    }


def _render_workspace_page(
    request: Request,
    identity: Identity,
    workspace_id: int,
    *,
    status: int = 200,
    after: str = "",
    member_after: str = "",
    history_before: int = 0,
    audit_filters: AuditFilter | None = None,
    overrides: dict[str, object] | None = None,
) -> Response:
    state = request.app.state
    filters = audit_filters or AuditFilter()
    try:
        workspace = workspaces.workspace_by_id(state.database, workspace_id)
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: read workspace failed")
        return _error_page(
            request, 500, "Easley could not load the admin page. Please try again."
        )
    try:
        with state.database.read() as session:
            current_policy = workspace_policy.get_policy(session, workspace)
            if current_policy.scope == "operator":
                return _admin_read_error(request)
        app_rows, next_after = workspaces.workspace_apps(
            state.database,
            workspace.id,
            after,
            native_url=lambda origin: (
                state.config.site_origin(origin).rstrip("/") + "/"
                if origin
                else ""
            ),
        )
        member_rows, next_member = workspaces.workspace_members(
            state.database, workspace.id, member_after
        )
        limits = workspaces.workspace_limits(
            state.database,
            workspace.id,
            default_apps=state.config.workspace_app_limit,
            default_members=state.config.workspace_member_limit,
        )
        now = datetime.now(UTC)
        with state.database.read() as session:
            token = read_cookie(state.config, request, "easley_session")
            current = credentials.control_session(
                session, token, credentials.utcnow()
            )
            if current is None or current.user.id != identity.user.id:
                return _redirect("/admin/login")
            if not state.config.is_admin(current.user.email):
                return _error_page(
                    request, 403, "You do not have access to Easley admin."
                )
            live_workspace = session.get(models.Workspace, workspace_id)
            if live_workspace is None:
                return _admin_read_error(request)
            workspace = live_workspace
            policy = workspace_policy.get_policy(session, workspace)
            if policy.scope == "operator":
                return _admin_read_error(request)
            policy_scope = policy.scope
            join_mode = policy.join_mode
            admitted_domain = policy.admitted_domain or ""
            custom_domains_enabled = bool(policy.custom_domains_enabled)
            policy_revision = policy.revision
            invitations = _admin_invitations(session, workspace.id, now)
            audit = audit_entries(
                session,
                workspace.id,
                history_before,
                filters=filters,
            )
            usage = signup_service.member_usage(
                session,
                workspace,
                now,
                state.config.workspace_member_limit,
            )
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: read workspace details failed")
        return _error_page(
            request, 500, "Easley could not load the admin page. Please try again."
        )
    response = HTMLResponse(status_code=status, headers=_HEADERS)
    csrf = csrf_for_session(
        state.database, state.config, request, response, identity
    )
    if csrf is None:
        return _redirect("/admin/login")
    configured = bool(state.config.custom_domains.configured)
    service = getattr(state, "domain_service", None)
    if service is not None and hasattr(service, "hosting_status"):
        try:
            configured = bool(service.hosting_status(workspace.id).installation_available)
        except Exception:
            _LOG.warning("admin: read domain hosting status failed")
    links = _workspace_page_links(
        workspace.id,
        after=after,
        next_after=next_after,
        member_after=member_after,
        next_member_after=next_member,
        history_before=history_before,
        history_next_before=audit.next_before,
        filters=filters,
    )
    data = AdminWorkspaceData(
        chrome=_workspace_page_headers(csrf, identity),
        workspace=AdminWorkspace(
            id=workspace.id,
            name=workspaces.display_name(workspace),
            kind=workspace.kind,
            owner_email=workspace.owner_email,
            created=day_time(
                workspaces.parse_timestamp(workspace.created_at)
            ),
        ),
        apps=[
            AdminWorkspaceApp(
                id=row.id,
                name=row.name,
                public=row.public,
                active=row.active,
                status=row.status,
                public_url=row.public_url,
                creator_email=row.creator_email,
                created_at=row.created_at,
                updated_by_email=row.updated_by_email,
                updated_at=row.updated_at,
            )
            for row in app_rows
        ],
        after=after,
        next_after=next_after,
        members=[
            AdminWorkspaceMember(
                email=row.email,
                pending=row.pending,
                created_at=row.created_at,
                expires_at=row.expires_at,
                user_id=(
                    row.user_id
                    if row.email != workspace.owner_email and not state.config.is_admin(row.email)
                    else 0
                ),
            )
            for row in member_rows
        ],
        member_after=member_after,
        next_member_after=next_member,
        member_removed=request.query_params.get("member_removed", "") == "1",
        app_limit=limits.apps,
        member_limit=limits.members,
        default_app_limit=limits.default_apps,
        default_member_limit=limits.default_members,
        limits_revision=limits.revision,
        limits_saved=request.query_params.get("limits", "") == "saved",
        policy_scope=policy_scope,
        join_mode=join_mode,
        admitted_domain=admitted_domain,
        custom_domains_enabled=custom_domains_enabled,
        policy_revision=policy_revision,
        access_saved=request.query_params.get("access", "") == "saved",
        hosting_saved=request.query_params.get("hosting", "") == "saved",
        install_hosting_configured=configured,
        install_hosting_label=(
            "Configured: Easley can prepare HTTPS for custom domains."
            if configured
            else "Not configured: custom domain setup is unavailable until an "
            "installation administrator configures shared hosting."
        ),
        usage_capacity=(
            f"Members {usage.members + usage.pending} of {usage.limit} used"
        ),
        available_places=usage.remaining,
        invitations=invitations,
        history=audit.events,
        history_before=history_before,
        history_next_before=audit.next_before,
        audit_app_options=audit.app_options,
        audit_action_options=audit.action_options,
        **links,
        join_mode_label=access_mode_label(join_mode, admitted_domain),
        scope_label={
            "operator": "Operator workspace",
            "managed": "Managed workspace",
            "standard": "Standard workspace",
        }.get(policy_scope, policy_scope),
    )
    if overrides:
        for name, value in overrides.items():
            setattr(data, name, value)
    return _apply_body(response, state.renderer.admin_workspace(data))


def _render_admin(
    request: Request, identity: Identity, status: int, data: AdminData
) -> Response:
    state = request.app.state
    response = HTMLResponse(status_code=status, headers=_HEADERS)
    csrf = csrf_for_session(
        state.database, state.config, request, response, identity
    )
    if csrf is None:
        return _redirect("/admin/login")
    try:
        rows = workspaces.list_admin_workspaces(state.database)
        with state.database.read() as session:
            policies = {
                policy.workspace_id: policy
                for policy in session.scalars(
                    select(models.WorkspacePolicy).where(
                        models.WorkspacePolicy.workspace_id.in_(
                            [row.id for row in rows]
                        )
                    )
                )
            } if rows else {}
        data.workspaces = [
            AdminWorkspace(
                id=row.id,
                name=row.name,
                kind=row.kind,
                owner_email=row.owner_email,
                created=day_time(row.created_at),
                running_apps=row.running_apps,
                scope=(
                    policies[row.id].scope
                    if row.id in policies
                    else "standard"
                ),
                join_mode=(
                    policies[row.id].join_mode
                    if row.id in policies
                    else ("domain" if row.kind == "domain" else "email")
                ),
            )
            for row in rows
            if row.id not in policies or policies[row.id].scope != "operator"
        ]
    except Exception:
        _LOG.error("admin: read administration data failed")
        return _error_page(
            request, 500, "Easley could not load the admin page. Please try again."
        )
    data.csrf_token = csrf
    data.chrome = _workspace_page_headers(csrf, identity)
    data.personal_login_url = state.config.base_url + "/login"
    data.inherit_app_limit = state.config.workspace_app_limit
    data.inherit_member_limit = state.config.workspace_member_limit
    return _apply_body(response, state.renderer.admin(data))


def _admin_read_error(request: Request) -> HTMLResponse:
    return _error_page(request, 404, "That workspace was not found.")


@router.api_route("/admin", methods=_READ)
def admin_home(request: Request) -> Response:
    identity, denied = _get_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    data = AdminData()
    personal = request.query_params.get("personal", "")
    if personal != "":
        try:
            data.personal_email = normalize_email(personal)
            data.personal_approved = True
        except InvalidEmail:
            pass
    return _render_admin(request, identity, 200, data)


@router.api_route("/admin/", methods=_READ)
def admin_home_slash(request: Request) -> RedirectResponse:
    return _permanent_redirect(request, "/admin")


@router.api_route("/admin/workspaces/{workspace_id}", methods=_READ)
def admin_workspace(request: Request, workspace_id: str) -> Response:
    identity, denied = _get_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    parsed = _parse_digits(workspace_id)
    if parsed is None or parsed < 1:
        return _error_page(request, 404, "That workspace was not found.")
    after = request.query_params.get("after", "")
    if after != "" and _APP_ID.fullmatch(after) is None:
        return _error_page(request, 400, "That app page is not valid.")
    member_after = request.query_params.get("member_after", "")
    if member_after != "":
        try:
            member_after = normalize_email(member_after)
        except InvalidEmail:
            return _error_page(request, 400, "That member page is not valid.")
        if len(member_after) > 254:
            return _error_page(request, 400, "That member page is not valid.")
    try:
        audit_filters = parse_audit_filters(request.query_params)
    except ValueError:
        return _error_page(request, 400, "That audit filter is not valid.")
    try:
        history_before = parse_audit_cursor(
            request.query_params, "history_before"
        )
    except ValueError:
        return _error_page(request, 400, "That history page is not valid.")
    return _render_workspace_page(
        request,
        identity,
        parsed,
        after=after,
        member_after=member_after,
        history_before=history_before,
        audit_filters=audit_filters,
    )


@router.api_route("/admin/workspaces/{workspace_id}/", methods=_READ)
def admin_workspace_slash(
    request: Request, workspace_id: str
) -> RedirectResponse:
    return _permanent_redirect(request, f"/admin/workspaces/{workspace_id}")


@router.post("/admin/workspaces/{workspace_id}/limits")
async def admin_workspace_limits(request: Request, workspace_id: str) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(_limits_post, request, workspace_id, form)


def _limits_post(
    request: Request, workspace_id: str, form: dict[str, str]
) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    parsed = _parse_digits(workspace_id)
    if parsed is None or parsed < 1:
        return _error_page(request, 404, "That workspace was not found.")
    revision = _parse_signed(form.get("revision", ""))
    app_limit, app_ok = _limit_override(form, "app_limit")
    member_limit, member_ok = _limit_override(form, "member_limit")
    if revision is None or revision < 0 or not app_ok or not member_ok:
        return _error_page(
            request,
            422,
            "Enter a positive whole number for each custom limit, or leave it "
            "blank to use the default.",
        )
    try:
        workspaces.set_workspace_limits(
            request.app.state.database,
            parsed,
            revision,
            app_limit=app_limit,
            member_limit=member_limit,
            actor_id=identity.user.id,
            session_id=identity.session.id,
        )
    except workspaces.WorkspaceLimitsChanged:
        return _error_page(
            request,
            409,
            "These limits changed while you were editing. Open the workspace "
            "again and review the current limits.",
        )
    except workspaces.AdminNotFound:
        return _error_page(
            request,
            404,
            "The workspace or your session is no longer available. Open Easley "
            "admin and try again.",
        )
    except workspaces.InvalidWorkspaceLimits:
        return _error_page(
            request,
            422,
            "Enter a positive whole number for each custom limit, or leave it "
            "blank to use the default.",
        )
    except Exception:
        _LOG.error("admin: save workspace limits failed")
        return _error_page(
            request,
            500,
            "Easley could not save the workspace limits. Try again.",
        )
    return _redirect(
        f"/admin/workspaces/{parsed}?limits=saved#workspace-limits"
    )


@router.post("/admin/workspaces/{workspace_id}/access")
async def admin_workspace_access(request: Request, workspace_id: str) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(_access_post, request, workspace_id, form)


def _access_post(
    request: Request, workspace_id: str, form: dict[str, str]
) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    parsed = _parse_digits(workspace_id)
    if parsed is None or parsed < 1:
        return _error_page(request, 404, "That workspace was not found.")
    revision = _parse_signed(form.get("revision", ""))
    if revision is None or revision < 0:
        return _error_page(
            request,
            422,
            "Open the workspace again and review the current access settings.",
        )
    join_mode, admitted_domain = _access_selection(form)
    state = request.app.state
    try:
        workspace = workspaces.workspace_by_id(state.database, parsed)
        with state.database.read() as session:
            policy = workspace_policy.get_policy(session, workspace)
            old_mode = policy.join_mode
            old_domain = policy.admitted_domain
            current_revision = policy.revision
        if current_revision != revision:
            return _render_workspace_page(
                request,
                identity,
                parsed,
                status=409,
                overrides={
                    "access_error": (
                        "These workspace settings changed while you were "
                        "editing. Open the workspace again and review the "
                        "current settings."
                    )
                },
            )
        mode, domain = workspace_policy.normalize_access(join_mode, admitted_domain)
        count = workspace_policy.preview_revocations(
            state.database, parsed, mode, domain
        )
    except PolicyError as exc:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=422,
            overrides={"access_error": str(exc)},
        )
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: prepare workspace access change failed")
        return _error_page(
            request,
            500,
            "Easley could not save the workspace access settings. Try again.",
        )
    changed = (mode, domain) != (old_mode, old_domain)
    if changed and count > 0:
        raw_confirmed = (form.get("confirm_revocations") or "").strip()
        if raw_confirmed == "":
            return _render_workspace_page(
                request,
                identity,
                parsed,
                overrides={
                    "confirm_access": True,
                    "confirm_join_mode": mode,
                    "confirm_admitted_domain": domain or "",
                    "confirm_revocations": count,
                    "confirm_current_label": access_mode_label(old_mode, old_domain or ""),
                    "confirm_new_label": access_mode_label(mode, domain or ""),
                },
            )
        confirmed = _parse_digits(raw_confirmed)
        if confirmed != count:
            return _render_workspace_page(
                request,
                identity,
                parsed,
                status=409,
                overrides={
                    "access_error": (
                        "The number of pending invitations changed while you were "
                        "reviewing. Review the current count and confirm again."
                    ),
                    "confirm_access": True,
                    "confirm_join_mode": mode,
                    "confirm_admitted_domain": domain or "",
                    "confirm_revocations": count,
                    "confirm_current_label": access_mode_label(old_mode, old_domain or ""),
                    "confirm_new_label": access_mode_label(mode, domain or ""),
                },
            )
    try:
        workspace_policy.update_policy(
            state.database,
            identity.user.id,
            parsed,
            revision,
            session_id=identity.session.id,
            join_mode=mode,
            admitted_domain=domain,
            confirm_revocations=count if changed else 0,
        )
    except PolicyConflict:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=409,
            overrides={
                "access_error": (
                    "These workspace settings changed while you were editing. "
                    "Open the workspace again and review the current settings."
                )
            },
        )
    except PolicyError as exc:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=422,
            overrides={"access_error": str(exc)},
        )
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: save workspace access failed")
        return _error_page(
            request,
            500,
            "Easley could not save the workspace access settings. Try again.",
        )
    return _redirect(
        f"/admin/workspaces/{parsed}?access=saved#workspace-access"
    )


@router.post("/admin/workspaces/{workspace_id}/hosting")
async def admin_workspace_hosting(request: Request, workspace_id: str) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(_hosting_post, request, workspace_id, form)


def _hosting_post(
    request: Request, workspace_id: str, form: dict[str, str]
) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    parsed = _parse_digits(workspace_id)
    if parsed is None or parsed < 1:
        return _error_page(request, 404, "That workspace was not found.")
    revision = _parse_signed(form.get("revision", ""))
    if revision is None or revision < 0:
        return _error_page(
            request,
            422,
            "Open the workspace again and review the current hosting settings.",
        )
    enabled = _bool_value(form.get("custom_domains_enabled"))
    state = request.app.state
    try:
        workspace_policy.update_policy(
            state.database,
            identity.user.id,
            parsed,
            revision,
            session_id=identity.session.id,
            custom_domains_enabled=enabled,
        )
    except PolicyConflict:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=409,
            overrides={
                "hosting_error": (
                    "These workspace settings changed while you were editing. "
                    "Open the workspace again and review the current settings."
                )
            },
        )
    except PolicyError as exc:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=422,
            overrides={"hosting_error": str(exc)},
        )
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: save workspace hosting failed")
        return _error_page(
            request,
            500,
            "Easley could not save the hosting settings. Try again.",
        )
    return _redirect(
        f"/admin/workspaces/{parsed}?hosting=saved#workspace-hosting"
    )


def _member_preview(
    request: Request, identity: Identity, workspace_id: int, member_id: int
):
    state = request.app.state
    return membership.preview_removal(
        state.database,
        workspace_id,
        member_id,
        actor_id=identity.user.id,
        session_id=identity.session.id,
        is_admin=state.config.is_admin,
    )


def _member_remove_problem(request: Request, exc: Exception) -> HTMLResponse:
    if isinstance(exc, membership.RemovalNotFound):
        return _error_page(
            request, 404, str(exc) or "That member was not found."
        )
    if isinstance(exc, membership.RemovalForbidden):
        return _error_page(
            request, 403, str(exc) or "You cannot remove this member."
        )
    return _error_page(
        request,
        409,
        str(exc)
        or "This member changed. Open the workspace again and review the member.",
    )


def _render_member_remove_page(
    request: Request,
    identity: Identity,
    workspace_id: int,
    member_id: int,
    preview,
    *,
    status: int = 200,
    error: str = "",
) -> Response:
    state = request.app.state
    response = HTMLResponse(status_code=status, headers=_HEADERS)
    csrf = csrf_for_session(
        state.database, state.config, request, response, identity
    )
    if csrf is None:
        return _redirect("/admin/login")
    data = AdminMemberRemoveData(
        chrome=_workspace_page_headers(csrf, identity),
        csrf_token=csrf,
        workspace_id=workspace_id,
        member_id=member_id,
        member_email=preview.member_email,
        workspace_name=preview.workspace_name,
        apps=[name for _, name in preview.apps],
        recipients=[
            AdminMemberRemoveRecipient(id=recipient_id, email=email)
            for recipient_id, email in preview.recipients
        ],
        default_recipient_id=preview.default_recipient_id,
        expected_apps=membership.app_handover_digest([app_id for app_id, _ in preview.apps]),
        error=error,
    )
    return _apply_body(response, state.renderer.admin_member_remove(data))


@router.api_route(
    "/admin/workspaces/{workspace_id}/members/{member_id}/remove/",
    methods=_READ,
)
def admin_member_remove_slash(
    request: Request, workspace_id: str, member_id: str
) -> RedirectResponse:
    return _permanent_redirect(
        request,
        f"/admin/workspaces/{workspace_id}/members/{member_id}/remove",
    )


@router.api_route(
    "/admin/workspaces/{workspace_id}/members/{member_id}/remove",
    methods=_READ,
)
def admin_member_remove_get(
    request: Request, workspace_id: str, member_id: str
) -> Response:
    identity, denied = _get_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    parsed_workspace = _parse_digits(workspace_id)
    if parsed_workspace is None or parsed_workspace < 1:
        return _error_page(request, 404, "That workspace was not found.")
    parsed_member = _parse_digits(member_id)
    if parsed_member is None or parsed_member < 1:
        return _error_page(request, 404, "That member was not found.")
    try:
        preview = _member_preview(
            request, identity, parsed_workspace, parsed_member
        )
    except (
        membership.RemovalNotFound,
        membership.RemovalForbidden,
        membership.RemovalConflict,
    ) as exc:
        return _member_remove_problem(request, exc)
    except Exception:
        _LOG.error("admin: load member removal preview failed")
        return _error_page(
            request,
            500,
            "Easley could not load the member. Please try again.",
        )
    return _render_member_remove_page(
        request, identity, parsed_workspace, parsed_member, preview
    )


@router.post("/admin/workspaces/{workspace_id}/members/{member_id}/remove")
async def admin_member_remove(
    request: Request, workspace_id: str, member_id: str
) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(
        _member_remove_post, request, workspace_id, member_id, form
    )


def _member_remove_post(
    request: Request,
    workspace_id: str,
    member_id: str,
    form: dict[str, str],
) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    parsed_workspace = _parse_digits(workspace_id)
    if parsed_workspace is None or parsed_workspace < 1:
        return _error_page(request, 404, "That workspace was not found.")
    parsed_member = _parse_digits(member_id)
    if parsed_member is None or parsed_member < 1:
        return _error_page(request, 404, "That member was not found.")
    expected_apps = form.get("expected_apps", "")
    if re.fullmatch(r"[0-9a-f]{64}", expected_apps) is None:
        return _error_page(
            request,
            422,
            "Open the workspace again and review the member before removing them.",
        )
    raw_recipient = (form.get("recipient_id") or "").strip()
    if raw_recipient == "":
        recipient_id: int | None = None
    else:
        recipient_id = _parse_digits(raw_recipient)
        if recipient_id is None or recipient_id < 1:
            return _error_page(
                request,
                422,
                "Choose a valid member to receive the apps.",
            )
    state = request.app.state
    try:
        membership.remove_member(
            state.database,
            parsed_workspace,
            parsed_member,
            actor_id=identity.user.id,
            session_id=identity.session.id,
            is_admin=state.config.is_admin,
            recipient_id=recipient_id,
            expected_apps=expected_apps,
        )
    except membership.RemovalConflict as exc:
        message = str(exc) or (
            "This member or their apps changed while you were confirming. "
            "Review the changes and try again."
        )
        try:
            preview = _member_preview(
                request, identity, parsed_workspace, parsed_member
            )
        except (
            membership.RemovalNotFound,
            membership.RemovalForbidden,
            membership.RemovalConflict,
        ) as problem:
            return _member_remove_problem(request, problem)
        except Exception:
            _LOG.error("admin: reload member removal preview failed")
            return _error_page(
                request,
                500,
                "Easley could not load the member. Please try again.",
            )
        return _render_member_remove_page(
            request,
            identity,
            parsed_workspace,
            parsed_member,
            preview,
            status=409,
            error=message,
        )
    except (membership.RemovalNotFound, membership.RemovalForbidden) as exc:
        return _member_remove_problem(request, exc)
    except Exception:
        _LOG.error("admin: remove workspace member failed")
        return _error_page(
            request,
            500,
            "Easley could not remove the member. Try again.",
        )
    return _redirect(
        f"/admin/workspaces/{parsed_workspace}"
        "?member_removed=1#workspace-invitations"
    )


@router.post("/admin/workspaces")
async def admin_create_workspace(request: Request) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(_create_workspace_post, request, form)


def _create_workspace_post(request: Request, form: dict[str, str]) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    state = request.app.state
    mode, domain = _access_selection(form)
    data = AdminData(
        workspace_name=form.get("name", "").strip(),
        join_mode=mode if mode in {"email", "link", "domain"} else "email",
        admitted_domain=domain,
        custom_domains_enabled=_bool_value(form.get("custom_domains_enabled")),
    )

    def fail(status: int, message: str) -> Response:
        data.error = message
        return _render_admin(request, identity, status, data)

    if not data.workspace_name:
        return fail(422, "Enter a workspace name.")
    try:
        workspace = workspaces.create_managed_workspace(
            state.database,
            identity.user.id,
            data.workspace_name,
            join_mode=data.join_mode,
            admitted_domain=(
                data.admitted_domain if data.join_mode == "domain" else None
            ),
            custom_domains_enabled=data.custom_domains_enabled,
            session_id=identity.session.id,
        )
    except WorkspaceNameInvalid:
        return fail(
            422,
            "Enter a workspace name with 4 to 60 allowed characters, including "
            "at least one letter or number.",
        )
    except WorkspaceNameUnavailable:
        return fail(
            409,
            "That workspace name is already in use. Enter a different name.",
        )
    except PolicyError as exc:
        message = str(exc)
        status = 409 if "already admitted" in message else 422
        return fail(status, message)
    except HostUnavailable:
        return fail(
            422,
            "Easley could not assign an internal workspace label. Try again.",
        )
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: create managed workspace failed")
        return _error_page(
            request,
            500,
            "Easley could not create the workspace. Please try again.",
        )
    return _redirect(f"/admin/workspaces/{workspace.id}")


@router.post("/admin/personal-workspaces")
async def admin_create_personal_workspace(request: Request) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(_create_personal_post, request, form)


def _create_personal_post(request: Request, form: dict[str, str]) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    data = AdminData(
        personal_name=form.get("name", "").strip(),
        personal_email=form.get("email", "").strip(),
    )

    def fail(status: int, message: str) -> Response:
        data.personal_error = message
        return _render_admin(request, identity, status, data)

    try:
        email = normalize_email(data.personal_email)
    except InvalidEmail:
        return fail(422, "Enter a valid email address.")
    data.personal_email = email
    if data.personal_name == "":
        return fail(422, "Enter a workspace name.")
    if len(data.personal_name.encode("utf-8")) > 200:
        return fail(
            422, "Use a workspace name of 200 characters or fewer."
        )
    try:
        workspaces.admit_personal_workspace(
            request.app.state.database,
            identity.user.id,
            email,
            data.personal_name,
        )
    except InvalidAdminEmail:
        return fail(422, "Enter a valid email address.")
    except workspaces.InvalidPersonalName:
        return fail(422, "Enter a workspace name.")
    except MembershipConflict:
        return fail(422, "That email already belongs to a workspace.")
    except HostUnavailable:
        return fail(
            422, "Easley could not assign an internal workspace label. Try again."
        )
    except WorkspaceNameUnavailable:
        return fail(
            409,
            "That workspace name is already in use. Enter a different name.",
        )
    except Exception:
        _LOG.error("admin: admit personal workspace failed")
        return _error_page(
            request,
            500,
            "Easley could not approve this personal workspace. Try again.",
        )
    return _redirect("/admin?" + urlencode({"personal": email}) + "#personal-approved")


def _invite_form_values(form: dict[str, str], workspace_mode: str) -> tuple[str | None, str | None]:
    raw_email = (
        form.get("email")
        or form.get("claimant_email")
        or form.get("recipient")
        or ""
    ).strip()
    raw_delivery = (form.get("delivery_email") or "").strip()
    if workspace_mode == "link":
        return None, raw_delivery or raw_email or None
    return raw_email, raw_delivery or None


def _invite_dict(invite, mode: str, *, send_email: bool) -> dict[str, object]:
    claimant = invite.email or ""
    delivery = getattr(invite, "delivery_email", "") or ""
    if not delivery and claimant:
        delivery = claimant
    return {
        "token": invite.token,
        "id": invite.invite_id,
        "claimant": claimant,
        "delivery": delivery,
        "expires_at": invite.expires_at,
        "restriction": (
            f"Only {claimant}" if claimant else "Anyone with the invite link"
        ),
        "mode": mode,
        "send_email": send_email,
    }


def _invite_creation_response(
    request: Request,
    identity: Identity,
    workspace_id: int,
    created: dict[str, object],
    *,
    status: int = 201,
) -> Response:
    state = request.app.state
    link = state.config.base_url + "/invite/" + str(created["token"])
    notice = "No email was sent. Copy the link and share it privately."
    delivery = str(created.get("delivery") or "")
    if created.get("send_email"):
        if not delivery:
            notice = (
                "No delivery address was entered, so no email was sent. Copy "
                "the link and share it privately."
            )
        else:
            workspace = workspaces.workspace_by_id(state.database, workspace_id)
            name = workspaces.display_name(workspace)
            body = (
                f"You have been invited to join the Easley workspace “{name}”.\n\n"
                f"Open this link to verify your email and set up your account:\n"
                f"{link}\n\n"
                "The link expires in 7 days and can be used once. "
                "Only the person who verifies an eligible address can claim it."
            )
            try:
                state.sender(Message(delivery, "Your Easley invitation", body))
                notice = f"Invitation email sent to {delivery}."
            except Exception:
                _LOG.warning("admin: send invitation email failed")
                notice = (
                    "The invitation was saved, but Easley could not send the "
                    "email. Copy the link and share it privately, or reissue it."
                )
    return _render_workspace_page(
        request,
        identity,
        workspace_id,
        status=status,
        overrides={
            "invite_url": link,
            "invite_recipient": delivery or str(created.get("claimant") or ""),
            "invite_restriction": str(created.get("restriction") or ""),
            "invite_expires": day_time(
                workspaces.parse_timestamp(str(created.get("expires_at") or ""))
            ),
            "invite_notice": notice,
            "invite_email": str(created.get("claimant") or ""),
            "invite_send_email": bool(created.get("send_email")),
        },
    )


def _workspace_invite_mode(state, workspace_id: int) -> str:
    workspace = workspaces.workspace_by_id(state.database, workspace_id)
    with state.database.read() as session:
        policy = workspace_policy.get_policy(session, workspace)
        return policy.join_mode


@router.post("/admin/workspaces/{workspace_id}/invitations")
@router.post("/admin/workspaces/{workspace_id}/invites")
async def admin_workspace_invite_create(
    request: Request, workspace_id: str
) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(
        _invite_create_post, request, workspace_id, form
    )


def _invite_create_post(
    request: Request, workspace_id: str, form: dict[str, str]
) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    parsed = _parse_digits(workspace_id)
    if parsed is None or parsed < 1:
        return _error_page(request, 404, "That workspace was not found.")
    state = request.app.state
    email_input = (form.get("email") or "").strip()
    send_email = _bool_value(form.get("send_email"))

    def fail(status: int, message: str) -> Response:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=status,
            overrides={
                "invite_error": message,
                "invite_email": email_input,
                "invite_send_email": send_email,
            },
        )

    try:
        mode = _workspace_invite_mode(state, parsed)
        caller_email, caller_delivery = _invite_form_values(form, mode)
        invite = invites.create_admin_invite(
            state.database,
            identity.user.id,
            parsed,
            email=caller_email,
            delivery_email=caller_delivery,
            member_limit=state.config.workspace_member_limit,
            session_id=identity.session.id,
        )
        created = _invite_dict(invite, mode, send_email=send_email)
    except (InvalidEmail, signup_service.InvalidEmail):
        return fail(422, "Enter a valid email address.")
    except invites.InviteEmailMismatch:
        return fail(422, "Enter a valid email address for this workspace.")
    except invites.InviteDomainMismatch as exc:
        return fail(422, str(exc).capitalize() + ".")
    except PolicyError as exc:
        return fail(422, str(exc))
    except MemberLimitReached as exc:
        return fail(
            409,
            f"This workspace has reached its member limit of {exc.limit}. "
            "Check its members and pending invitations before inviting someone new.",
        )
    except (MembershipConflict, invites.InviteUnavailable) as exc:
        return fail(
            409,
            "That email already belongs to another workspace."
            if isinstance(exc, MembershipConflict)
            else "This account already has a password. Invitations cannot reset passwords.",
        )
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: create workspace invitation failed")
        return _error_page(
            request,
            500,
            "Easley could not create the invitation. Try again.",
        )
    return _invite_creation_response(request, identity, parsed, created)


@router.post("/admin/workspaces/{workspace_id}/invitations/{invite_id}/reissue")
@router.post("/admin/workspaces/{workspace_id}/invites/{invite_id}/reissue")
async def admin_workspace_invite_reissue(
    request: Request, workspace_id: str, invite_id: str
) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(
        _invite_reissue_post, request, workspace_id, invite_id, form
    )


def _invite_reissue_post(
    request: Request,
    workspace_id: str,
    invite_id: str,
    form: dict[str, str],
) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    parsed = _parse_digits(workspace_id)
    if parsed is None or parsed < 1:
        return _error_page(request, 404, "That workspace was not found.")
    if not invite_id or len(invite_id) > 128 or not all(
        char.isalnum() or char in "_-" for char in invite_id
    ):
        return _error_page(request, 404, "That invitation was not found.")
    state = request.app.state
    try:
        mode = _workspace_invite_mode(state, parsed)
        invite = invites.reissue_admin_invite(
            state.database,
            identity.user.id,
            parsed,
            invite_id,
            session_id=identity.session.id,
        )
        created = _invite_dict(
            invite, mode, send_email=_bool_value(form.get("send_email"))
        )
    except PolicyError as exc:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=409,
            overrides={"invite_error": str(exc)},
        )
    except invites.InviteUnavailable:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=409,
            overrides={"invite_error": "That invitation is no longer available."},
        )
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: reissue workspace invitation failed")
        return _error_page(
            request,
            500,
            "Easley could not reissue the invitation. Try again.",
        )
    return _invite_creation_response(request, identity, parsed, created)


@router.post("/admin/workspaces/{workspace_id}/invitations/{invite_id}/revoke")
@router.post("/admin/workspaces/{workspace_id}/invites/{invite_id}/revoke")
async def admin_workspace_invite_revoke(
    request: Request, workspace_id: str, invite_id: str
) -> Response:
    try:
        form = await read_form(request)
    except InvalidForm:
        return _error_page(request, 400, "Bad request.")
    return await run_in_threadpool(
        _invite_revoke_post, request, workspace_id, invite_id, form
    )


def _invite_revoke_post(
    request: Request,
    workspace_id: str,
    invite_id: str,
    form: dict[str, str],
) -> Response:
    identity, denied = _post_guard(request)
    if denied is not None:
        return denied
    assert identity is not None
    if not _csrf_ok(request, identity, form):
        return _csrf_rejected(request)
    parsed = _parse_digits(workspace_id)
    if parsed is None or parsed < 1:
        return _error_page(request, 404, "That workspace was not found.")
    if not invite_id or len(invite_id) > 128 or not all(
        char.isalnum() or char in "_-" for char in invite_id
    ):
        return _error_page(request, 404, "That invitation was not found.")
    state = request.app.state
    try:
        invites.revoke_admin_invite(
            state.database,
            identity.user.id,
            parsed,
            invite_id,
            session_id=identity.session.id,
        )
    except PolicyError as exc:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=422,
            overrides={"invite_error": str(exc)},
        )
    except invites.InviteUnavailable:
        return _render_workspace_page(
            request,
            identity,
            parsed,
            status=409,
            overrides={"invite_error": "That invitation is no longer available."},
        )
    except workspaces.AdminNotFound:
        return _admin_read_error(request)
    except Exception:
        _LOG.error("admin: revoke workspace invitation failed")
        return _error_page(
            request,
            500,
            "Easley could not revoke the invitation. Try again.",
        )
    return _redirect(
        f"/admin/workspaces/{parsed}?invites=revoked#workspace-invitations"
    )


__all__ = ["router"]
