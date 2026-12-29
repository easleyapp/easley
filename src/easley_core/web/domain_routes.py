"""Workspace custom-domain dashboard pages.

Handlers resolve the control session and viewer on every request, check
session-bound CSRF tokens on unsafe forms and delegate authorization,
revisions and provider work to ``state.domain_service``. The page model in
:mod:`easley_core.web.context` owns display rules; provider identifiers and raw
diagnostics never reach a response.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import replace
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ..api_routes import _availability, _list_apps, _native_url
from ..apps import catalog
from ..domains import (
    Actor,
    AddRequest,
    Code,
    DNSProvider,
    DomainView,
    HostnameView,
    InstructionPurpose,
    Problem,
    PublicPhase,
    PublicReason,
    Role,
    Summary,
    is_code,
    public_message,
    relative_dns_name,
)
from ..domains.setup import SETUP_PROVIDERS
from ..domains.status import PublicState
from ..identity.credentials import Identity, new_token, valid_csrf
from ..identity.http import (
    InvalidForm,
    csrf_for_session,
    current_identity,
    read_cookie,
    read_form,
)
from ..store import models
from .chrome import PageChrome
from .context import (
    DOMAIN_CHECK_FAILED,
    DOMAIN_CHECK_PASSED,
    DOMAIN_CHECK_PENDING,
    DOMAIN_CHECK_UNKNOWN,
    DOMAIN_STATUS_ATTENTION,
    DOMAIN_STATUS_CONNECTED,
    DOMAIN_STATUS_CONNECTING,
    DOMAIN_STATUS_DISCONNECTING,
    DOMAIN_STATUS_DRAFT,
    DOMAIN_STATUS_PREPARING,
    DOMAIN_STATUS_READY,
    DOMAIN_STATUS_VERIFIED,
    DOMAIN_STATUS_WAITING,
    AppDomainStartData,
    DNSRecordView,
    DomainActionConfirm,
    DomainAppView,
    DomainCheckView,
    DomainDetailData,
    DomainHostView,
    DomainsListData,
    DomainSummaryView,
    domain_time,
)

router = APIRouter()
_LOG = logging.getLogger(__name__)

_READ = ["GET", "HEAD"]
_LIST_PATH = "/workspace/domains"
_APP_SETUP_PATH = "/apps/{app_id}/domains/add"
_STALE_FORM = "This page was out of date. Reload the dashboard and try again."
_CREATOR_ONLY = "Only the app’s creator can manage this app."
_DOMAIN_ID = re.compile(r"[a-z0-9_-]{4,128}")
_APP_ID = re.compile(r"[a-z0-9_-]{4,64}")
_REQUEST_ID = re.compile(r"[0-9A-Fa-f_-]{16,128}")

_HEADERS = {
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


# ---------------------------------------------------------------------------
# Response and session helpers
# ---------------------------------------------------------------------------


def _page(
    request: Request, method: str, data: object, *, status: int = 200,
    cookies: list[str] | None = None,
) -> HTMLResponse:
    body = getattr(request.app.state.renderer, method)(data)
    response = HTMLResponse(body, status_code=status, headers=_HEADERS)
    for value in cookies or ():
        response.headers.append("set-cookie", value)
    return response


def _error_page(request: Request, status: int, message: str) -> HTMLResponse:
    state = request.app.state
    body = state.renderer.error(message, state.config.base_url)
    return HTMLResponse(body, status_code=status, headers=_HEADERS)


def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303, headers=_HEADERS)


def _redirect_path(request: Request, path: str) -> RedirectResponse:
    if request.url.query:
        path += "?" + request.url.query
    return RedirectResponse(path, status_code=308, headers=_HEADERS)


def _session_csrf(
    state, request: Request, identity: Identity
) -> tuple[str, list[str]]:
    """Resolve the session CSRF token and any rotated cookie header."""
    holder = Response()
    token = csrf_for_session(
        state.database, state.config, request, holder, identity
    )
    return token or "", holder.headers.getlist("set-cookie")


def _signed_in_chrome(state, identity: Identity, csrf: str) -> PageChrome:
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
        identity.user.email.casefold()
        == (workspace.owner_email or "").casefold()
    )


def _domain_actor(identity: Identity) -> Actor:
    return Actor(
        workspace_id=identity.workspace.id,
        user_id=identity.user.id,
        session_id_hash=identity.session.id,
    )


def _dashboard_actor(identity: Identity) -> catalog.Actor:
    return catalog.Actor(
        workspace_id=identity.workspace.id,
        user_id=identity.user.id,
        can_read=True,
        can_manage=True,
    )


def _service(state):
    return getattr(state, "domain_service", None)


def _valid_domain_id(raw: str) -> bool:
    return _DOMAIN_ID.fullmatch(raw.strip()) is not None


def _valid_app_id(raw: str) -> bool:
    return _APP_ID.fullmatch(raw.strip()) is not None


def _valid_request_id(raw: str) -> bool:
    return _REQUEST_ID.fullmatch(raw.strip()) is not None


def _detail_url(domain_id: str) -> str:
    return _LIST_PATH + "/" + domain_id


def _redirect_domain(
    request: Request, domain_id: str, notice: str
) -> Response:
    target = _detail_url(domain_id)
    if notice:
        target += "?" + urlencode({"notice": notice})
    return _respond_redirect(request, target)


def _redirect_domain_list(request: Request, notice: str) -> Response:
    target = _LIST_PATH
    if notice:
        target += "?" + urlencode({"notice": notice})
    return _respond_redirect(request, target)


def _respond_redirect(request: Request, target: str) -> Response:
    if (request.headers.get("hx-request") or "").strip().lower() == "true":
        return Response(
            status_code=204,
            headers={**_HEADERS, "HX-Redirect": target},
        )
    return _redirect(target)


def _notice(code: str) -> str:
    return {
        "added": "Domain added. Add the DNS record shown, then check ownership.",
        "ownership-verified": (
            "Ownership verified. Choose an app now, or return when one is ready."
        ),
        "ownership-pending": (
            "Easley could not verify the ownership record yet. Keep it in place "
            "and check again."
        ),
        "provider-updated": "DNS guidance updated.",
        "prepared": (
            "HTTPS preparation started. Add the certificate records shown if any "
            "are listed."
        ),
        "https-pending": (
            "Easley is still preparing HTTPS. Return here for the current records."
        ),
        "ready": (
            "HTTPS is ready. Review the selected app and request connection."
        ),
        "connected": "Domain connected. It now serves the selected app.",
        "connection-pending": (
            "Connection requested. Add or correct the routing records; Easley "
            "keeps checking."
        ),
        "disconnected": (
            "App disconnected. This workspace keeps the verified domain."
        ),
        "connection-canceled": (
            "Connection canceled. This workspace keeps the verified domain."
        ),
        "removed": (
            "Domain removal started. Easley stops serving it now and completes "
            "any provider cleanup in the background."
        ),
        "checked": "Domain checks updated.",
    }.get(code, "")


# ---------------------------------------------------------------------------
# Failure and form helpers
# ---------------------------------------------------------------------------


def _failure_status(exc: Problem) -> tuple[int, str]:
    """Map a typed domain failure to a browser status and safe copy."""
    code = exc.code
    if code == Code.DOMAIN_NOT_FOUND:
        return 404, "Domain not found."
    if code == Code.DOMAIN_FORBIDDEN:
        return 403, "You do not have access to manage this domain."
    if code == Code.DOMAIN_CONFLICT:
        return (
            409,
            ("This request conflicts with an existing domain setup. Reload the "
            "domain list and try again."),
        )
    if code == Code.DOMAIN_LIMIT_REACHED:
        return 409, "This workspace already uses its hostname limit."
    if code == Code.DOMAIN_STALE:
        return 409, _STALE_FORM
    if code == Code.CLAIM_EXPIRED:
        return 410, (
            "This ownership claim expired. Remove the domain and add it again."
        )
    if code == Code.DOMAIN_NOT_VERIFIED:
        return 409, "Verify ownership before continuing."
    return _code_status(code), public_message(code)


def _code_status(code: Code) -> int:
    if code in {
        Code.HOSTNAME_INVALID,
        Code.HOSTNAME_RESERVED,
        Code.HOSTNAME_UNSUPPORTED,
        Code.HOSTNAME_NOT_REGISTRABLE,
        Code.HOSTNAME_IS_IP,
        Code.HOSTNAME_IS_URL,
    }:
        return 422
    if code == Code.DOMAIN_NOT_FOUND:
        return 404
    if code in {Code.DOMAIN_FORBIDDEN, Code.HOSTING_DISABLED}:
        return 403
    if code in {
        Code.CLAIM_MISSING,
        Code.CLAIM_EXPIRED,
        Code.PROVIDER_CONFLICT,
        Code.DOMAIN_CONFLICT,
        Code.HOSTNAME_IN_WORKSPACE,
        Code.HOSTNAME_TAKEN,
        Code.HTTPS_REQUIRED,
        Code.DOMAIN_LIMIT_REACHED,
        Code.DOMAIN_STALE,
        Code.DOMAIN_BUSY,
        Code.DOMAIN_NOT_VERIFIED,
        Code.APP_UNAVAILABLE,
        Code.PROVIDER_NOT_FOUND,
        Code.PROVIDER_REJECTED,
    }:
        return 409
    if code == Code.REQUEST_INVALID:
        return 400
    if code in {
        Code.DNS_UNAVAILABLE,
        Code.PROVIDER_UNAVAILABLE,
        Code.PROVIDER_RATE_LIMITED,
        Code.PROVIDER_AMBIGUOUS,
        Code.EVIDENCE_UNAVAILABLE,
        Code.ROUTE_UNAVAILABLE,
    }:
        return 503
    if code == Code.INTERNAL:
        return 500
    return 400


def _domain_session(
    request: Request, return_to: str
) -> tuple[Identity | None, Response | None]:
    state = request.app.state
    identity = current_identity(state.database, state.config, request)
    if identity is None:
        return None, _redirect(
            "/login?" + urlencode({"return_to": return_to})
        )
    return identity, None


async def _begin_action(
    request: Request,
) -> tuple[Identity | None, dict[str, str] | None, Response | None]:
    """Require a control session, a bounded form and session-bound CSRF."""
    state = request.app.state
    domain_id = request.path_params.get("domain_id", "")
    return_to = (
        _detail_url(domain_id) if _valid_domain_id(domain_id) else _LIST_PATH
    )
    app_id = request.path_params.get("app_id", "")
    if _valid_app_id(app_id):
        return_to = _APP_SETUP_PATH.format(app_id=app_id)
    identity = await run_in_threadpool(
        current_identity, state.database, state.config, request
    )
    if identity is None:
        return None, None, _redirect(
            "/login?" + urlencode({"return_to": return_to})
        )
    try:
        form = await read_form(request)
    except InvalidForm:
        return None, None, _error_page(request, 400, "Bad request.")
    cookie = read_cookie(request.app.state.config, request, "easley_csrf")
    if not valid_csrf(identity, cookie, form.get("csrf", "")):
        return (
            None,
            None,
            _error_page(
                request, 403, "Invalid form. Reload the page and try again."
            ),
        )
    return identity, form, None


def _domain_revision(
    request: Request, form: dict[str, str], current: int
) -> tuple[int, Response | None]:
    try:
        revision = int((form.get("revision") or "").strip())
    except ValueError:
        return 0, _error_page(request, 409, _STALE_FORM)
    if revision < 0 or revision != current:
        return 0, _error_page(request, 409, _STALE_FORM)
    return revision, None


def _provider(raw: str) -> DNSProvider:
    value = raw.strip()
    if value in (
        DNSProvider.CLOUDFLARE.value,
        DNSProvider.OTHER.value,
    ):
        return DNSProvider(value)
    return DNSProvider.UNSURE


def _provider_choice(raw: str) -> DNSProvider | None:
    value = raw.strip()
    if value in (
        DNSProvider.CLOUDFLARE.value,
        DNSProvider.OTHER.value,
        DNSProvider.UNSURE.value,
    ):
        return DNSProvider(value)
    return None


def _setup_start(
    request: Request, identity: Identity,
) -> tuple[AppDomainStartData, list[str]] | Response:
    app_id = request.path_params["app_id"]
    if not _valid_app_id(app_id):
        return _error_page(request, 404, "App not found.")
    state = request.app.state
    try:
        app = catalog.get_app(state.database, _dashboard_actor(identity), app_id)
    except catalog.AppNotFound:
        return _error_page(request, 404, "App not found.")
    if app.creator_id != identity.user.id:
        return _error_page(request, 403, _CREATOR_ONLY)
    service = _service(state)
    if service is None:
        return _error_page(request, 503, "Domain setup is not available right now.")
    csrf, cookies = _session_csrf(state, request, identity)
    try:
        workspace_allowed = bool(service.workspace_allowed(identity.workspace.id))
    except Exception:
        workspace_allowed = True
    data = AppDomainStartData(
        chrome=_signed_in_chrome(state, identity, csrf),
        workspace_name=_workspace_name(identity.workspace),
        csrf_token=csrf, request_id=new_token(),
        provisioning_available=service.provisioning_available,
        workspace_allowed=workspace_allowed,
        app=DomainAppView(
            id=app.id, name=app.name, public=bool(app.public),
            available=_availability(app) == "running", created_by_me=True,
        ),
    )
    return data, cookies


@router.api_route(_APP_SETUP_PATH, methods=_READ)
def app_domain_start(request: Request) -> Response:
    identity, response = _domain_session(request, request.url.path)
    if response is not None:
        return response
    start = _setup_start(request, identity)
    if isinstance(start, Response):
        return start
    data, cookies = start
    try:
        current = _service(request.app.state).app_setup(_domain_actor(identity), data.app.id)
    except Problem as exc:
        return _render_domain_failure(request, exc)
    if current is not None:
        response = _redirect_domain(request, current.id, "")
        for cookie in cookies:
            response.headers.append("set-cookie", cookie)
        return response
    return _page(request, "app_domain_start", data, cookies=cookies)


@router.post(_APP_SETUP_PATH)
async def app_domain_submit(request: Request) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    start = await run_in_threadpool(_setup_start, request, identity)
    if isinstance(start, Response):
        return start
    data, cookies = start
    service = _service(request.app.state)
    allowed = True
    if service is not None:
        checker = getattr(service, "workspace_allowed", None)
        if callable(checker):
            try:
                allowed = bool(checker(identity.workspace.id))
            except Exception:
                allowed = True
    if not allowed:
        data.error = public_message(Code.HOSTING_DISABLED)
        return _page(
            request,
            "app_domain_start",
            data,
            status=403,
            cookies=cookies,
        )
    data.hostname = (form.get("domain") or "").strip()[:1025]
    action = form.get("action")
    choice = (form.get("dns_provider") or "auto").strip()
    status = 200
    if action not in ("check", "continue", "www") or choice not in ("auto", *SETUP_PROVIDERS):
        return _error_page(request, 400, "Review the form and try again.")
    data.provider_choice = choice
    try:
        inspection = await run_in_threadpool(
            service.inspect_address, ("www." if action == "www" else "") + data.hostname,
        )
        data.hostname = inspection.hostname
        data.zone = inspection.zone
        data.detected_provider = inspection.provider
        data.routing_state = inspection.routing_state
        data.provider = inspection.provider if choice == "auto" else choice
        if action == "continue" and not data.needs_subdomain:
            request_id = (form.get("request_id") or "").strip()
            if not _valid_request_id(request_id):
                return _error_page(request, 409, _STALE_FORM)
            domain = await run_in_threadpool(
                service.add, _domain_actor(identity), AddRequest(
                    hostname=data.hostname, dns_provider=_provider(data.provider),
                    request_id=request_id, app_id=data.app.id,
                    setup=replace(inspection, provider=data.provider),
                ),
            )
            return _redirect_domain(request, domain.id, "")
    except Problem as exc:
        status, data.error = _failure_status(exc)
        data.contact_support = exc.code == Code.HOSTNAME_TAKEN
        if status >= 500:
            _LOG.error("app domain setup failed", exc_info=exc)
    return _page(request, "app_domain_start", data, status=status, cookies=cookies)


# ---------------------------------------------------------------------------
# Domain list
# ---------------------------------------------------------------------------


@router.api_route(_LIST_PATH + "/", methods=_READ)
def redirect_workspace_domains(request: Request) -> RedirectResponse:
    return _redirect_path(request, _LIST_PATH)


@router.api_route(_LIST_PATH, methods=_READ)
def workspace_domains(request: Request) -> HTMLResponse:
    identity, response = _domain_session(request, _LIST_PATH)
    if response is not None:
        return response
    notice = _notice(request.query_params.get("notice", ""))
    return _render_domains(
        request, identity, 200, notice=notice, message="",
        add_name="", add_provider="",
    )


def _render_domains(
    request: Request,
    identity: Identity,
    status: int,
    *,
    notice: str = "",
    message: str = "",
    add_name: str = "",
    add_provider: str = "",
) -> HTMLResponse:
    state = request.app.state
    csrf, cookies = _session_csrf(state, request, identity)
    personal = _is_personal(identity.workspace)
    owner = _is_owner(identity)
    service = _service(state)
    try:
        workspace_allowed = bool(
            service.workspace_allowed(identity.workspace.id)
        ) if service is not None else True
    except Exception:
        workspace_allowed = True
    data = DomainsListData(
        chrome=_signed_in_chrome(state, identity, csrf),
        csrf_token=csrf,
        workspace_name=_workspace_name(identity.workspace),
        personal=personal,
        provisioning_available=(
            bool(service and service.provisioning_available)
        ),
        workspace_allowed=workspace_allowed,
        is_owner=owner,
        add_name=add_name,
        add_provider=add_provider,
        notice=notice,
        error=message,
        request_id=new_token(),
        limit=state.config.custom_domains.workspace_limit,
    )
    if service is None:
        data.load_failed = True
        status = 503
        data.error = "Domain setup is not available right now."
    else:
        try:
            views = service.list(_domain_actor(identity))
        except Problem as exc:
            list_status, text = _failure_status(exc)
            if list_status >= 500:
                _LOG.error("workspace domain list failed", exc_info=exc)
            status = list_status
            data.error = text
            data.load_failed = True
        except SQLAlchemyError:
            _LOG.error("workspace domain list failed", exc_info=True)
            status = 503
            data.error = "Easley could not load this workspace's domains."
            data.load_failed = True
        else:
            data.domains = [_summary(view) for view in views]
            data.used = sum(len(view.hostnames) for view in views)
    if data.limit > 0 and data.used >= data.limit:
        data.at_limit = True
    return _page(request, "workspace_domains", data, status=status, cookies=cookies)


@router.post(_LIST_PATH)
async def workspace_domain_add(request: Request) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    name = (form.get("domain") or "").strip()
    provider = (form.get("dns_provider") or "").strip()
    if not _is_personal(identity.workspace) or not _is_owner(identity):
        return _render_domains(
            request, identity, 403,
            message="Only the workspace owner can add a domain.",
            add_name=name, add_provider=provider,
        )
    state = request.app.state
    service = _service(state)
    if service is None:
        return _render_domains(
            request, identity, 503,
            message="Domain setup is not available right now.",
            add_name=name, add_provider=provider,
        )
    # Each dashboard registration covers one exact hostname.
    if form.get("include_www", ""):
        return _render_domains(
            request, identity, 422,
            message=(
                "Add one exact hostname. This setup does not add an extra www "
                "hostname or redirect."
            ),
            add_name=name, add_provider=provider,
        )
    request_id = (form.get("request_id") or "").strip()
    if not _valid_request_id(request_id):
        return _render_domains(
            request, identity, 409,
            message=_STALE_FORM,
            add_name=name, add_provider=provider,
        )
    try:
        view = await run_in_threadpool(
            service.add,
            _domain_actor(identity),
            AddRequest(
                hostname=name,
                dns_provider=_provider(provider),
                request_id=request_id,
            ),
        )
    except Problem as exc:
        status, message = _failure_status(exc)
        if status >= 500:
            _LOG.error("add workspace domain failed", exc_info=exc)
        return _render_domains(
            request, identity, status, message=message,
            add_name=name, add_provider=provider,
        )
    return _redirect_domain(request, view.id, "added")


# ---------------------------------------------------------------------------
# Domain detail
# ---------------------------------------------------------------------------


@router.api_route(_LIST_PATH + "/{domain_id}", methods=_READ)
def workspace_domain(request: Request) -> HTMLResponse:
    identity, response = _domain_session(request, request.url.path)
    if response is not None:
        return response
    view, response = _load_domain_by_path(request, identity)
    if response is not None:
        return response
    return _render_detail(
        request, identity, view, 200,
        notice=_notice(request.query_params.get("notice", "")), message="",
    )


@router.api_route(_LIST_PATH + "/{domain_id}/progress", methods=_READ)
def workspace_domain_progress(request: Request) -> Response:
    state = request.app.state
    identity = current_identity(state.database, state.config, request)
    if identity is None:
        return JSONResponse(
            {"error": "sign_in_required"}, status_code=401, headers=_HEADERS
        )
    domain_id = request.path_params.get("domain_id", "")
    if not _valid_domain_id(domain_id):
        return JSONResponse(
            {"error": "domain_not_found"}, status_code=404, headers=_HEADERS
        )
    service = _service(state)
    if service is None:
        return JSONResponse(
            {"error": "domain_unavailable"}, status_code=503, headers=_HEADERS
        )
    try:
        view = service.get(_domain_actor(identity), domain_id)
    except Problem as exc:
        status, _ = _failure_status(exc)
        if status >= 500:
            _LOG.error("workspace domain progress failed", exc_info=exc)
        return JSONResponse(
            {"error": "domain_unavailable"}, status_code=status, headers=_HEADERS
        )
    except SQLAlchemyError:
        _LOG.error("workspace domain progress failed", exc_info=True)
        return JSONResponse(
            {"error": "domain_unavailable"},
            status_code=503,
            headers=_HEADERS,
        )
    checked = _primary(view).last_checked_at or view.setup_checked_at
    return JSONResponse(
        {"version": _progress_version(view), "checked": domain_time(checked)},
        status_code=200, headers=_HEADERS,
    )


def _load_domain_by_path(
    request: Request, identity: Identity
) -> tuple[DomainView | None, Response | None]:
    domain_id = request.path_params.get("domain_id", "")
    if not _valid_domain_id(domain_id):
        return None, _error_page(request, 404, "Domain not found.")
    service = _service(request.app.state)
    if service is None:
        return None, _error_page(
            request, 503, "Domain setup is not available right now."
        )
    try:
        view = service.get(_domain_actor(identity), domain_id)
    except Problem as exc:
        return None, _render_domain_failure(request, exc)
    return view, None


def _render_domain_failure(request: Request, exc: Problem) -> HTMLResponse:
    status, message = _failure_status(exc)
    if status >= 500:
        _LOG.error("workspace domain action failed", exc_info=exc)
    return _error_page(request, status, message)


def _render_detail(
    request: Request,
    identity: Identity,
    view: DomainView,
    status: int,
    *,
    notice: str = "",
    message: str = "",
    disconnect: DomainActionConfirm | None = None,
    remove: DomainActionConfirm | None = None,
) -> HTMLResponse:
    state = request.app.state
    csrf, cookies = _session_csrf(state, request, identity)
    try:
        data = _detail_data(state, identity, view, csrf)
    except (Problem, SQLAlchemyError, catalog.CatalogError):
        _LOG.error(
            "load workspace domain detail failed", extra={"domain_id": view.id},
            exc_info=True,
        )
        return _error_page(
            request, 503, "Easley could not load this domain. Try again."
        )
    data.notice = notice
    data.error = message
    data.disconnect_confirm = disconnect
    data.remove_confirm = remove
    method = "app_domain_steps" if data.app_first and data.app else "workspace_domain"
    return _page(request, method, data, status=status, cookies=cookies)


def _domain_action_error(
    request: Request, identity: Identity, view: DomainView, exc: Problem
) -> HTMLResponse:
    status, message = _failure_status(exc)
    if exc.temporary:
        return _render_detail(
            request, identity, view, 200, message=message
        )
    if status >= 500:
        _LOG.error(
            "workspace domain action failed",
            extra={"domain_id": view.id}, exc_info=exc,
        )
    if status == 404:
        return _error_page(request, status, message)
    return _render_detail(
        request, identity, view, status, message=message
    )


# ---------------------------------------------------------------------------
# Domain actions
# ---------------------------------------------------------------------------


@router.post(_LIST_PATH + "/{domain_id}/dns-provider")
async def workspace_domain_set_dns_provider(request: Request) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    view, response = _load_domain_by_path(request, identity)
    if response is not None:
        return response
    if not view.can_set_dns_provider:
        return _error_page(
            request, 403,
            "Only the person who registered this domain can change its DNS guidance.",
        )
    revision, response = _domain_revision(request, form, view.revision)
    if response is not None:
        return response
    raw = (form.get("dns_provider") or "").strip()
    provider = raw if view.setup is not None and raw in SETUP_PROVIDERS else _provider_choice(raw)
    if provider is None:
        return _render_detail(
            request, identity, view, 422,
            message="Choose Cloudflare, another DNS provider, or not sure.",
        )
    service = _service(request.app.state)
    if service is None:
        return _error_page(
            request, 503, "Domain setup is not available right now."
        )
    try:
        updated = await run_in_threadpool(
            service.set_dns_provider,
            _domain_actor(identity), view.id, revision, provider,
        )
    except Problem as exc:
        return _domain_action_error(request, identity, view, exc)
    return _redirect_domain(request, updated.id, "provider-updated")


@router.post(_LIST_PATH + "/{domain_id}/check-ownership")
async def workspace_domain_verify(request: Request) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    view, response = _load_domain_by_path(request, identity)
    if response is not None:
        return response
    may_verify = view.can_set_dns_provider if view.setup is not None else _is_owner(identity)
    if not may_verify:
        return _error_page(request, 403, "You cannot verify this domain.")
    if view.setup is not None and view.claim.verified:
        return _redirect_domain(request, view.id, "")
    revision, response = _domain_revision(request, form, view.revision)
    if response is not None:
        return response
    service = _service(request.app.state)
    if service is None:
        return _error_page(
            request, 503, "Domain setup is not available right now."
        )
    try:
        updated = await run_in_threadpool(
            service.verify_ownership,
            _domain_actor(identity), view.id, revision,
        )
    except Problem as exc:
        if is_code(exc, Code.CLAIM_MISSING):
            return _render_detail(
                request, identity, view, 200,
                notice=_notice("ownership-pending"),
            )
        return _domain_action_error(request, identity, view, exc)
    notice = "ownership-pending"
    if updated.claim.verified:
        notice = "ownership-verified" if updated.setup is None else ""
    return _redirect_domain(request, updated.id, notice)


@router.post(_LIST_PATH + "/{domain_id}/prepare")
async def workspace_domain_prepare(request: Request) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    view, response = _load_domain_by_path(request, identity)
    if response is not None:
        return response
    if not view.can_prepare:
        return _error_page(request, 403, _CREATOR_ONLY)
    app_id = (form.get("app_id") or "").strip()
    if not _valid_app_id(app_id):
        return _render_detail(
            request, identity, view, 422,
            message="Choose an app you created.",
        )
    revision, response = _domain_revision(request, form, view.revision)
    if response is not None:
        return response
    service = _service(request.app.state)
    if service is None:
        return _error_page(
            request, 503, "Domain setup is not available right now."
        )
    try:
        updated = await run_in_threadpool(
            service.prepare,
            _domain_actor(identity), view.id, revision, app_id,
        )
    except Problem as exc:
        return _domain_action_error(request, identity, view, exc)
    notice = "prepared"
    if _primary(updated).summary == Summary.READY_TO_CONNECT:
        notice = "ready"
    return _redirect_domain(request, updated.id, notice)


@router.post(_LIST_PATH + "/{domain_id}/check-https")
async def workspace_domain_check_https(request: Request) -> Response:
    return await _check_domain(request, "https-pending")


@router.post(_LIST_PATH + "/{domain_id}/check-connection")
async def workspace_domain_check_connection(request: Request) -> Response:
    return await _check_domain(request, "checked")


def _can_check(identity: Identity, view: DomainView) -> bool:
    if view.setup is not None:
        return view.can_set_dns_provider and view.claim.verified
    if _is_owner(identity) or view.can_disconnect:
        return True
    return (
        view.target is not None
        and view.target.creator_id == identity.user.id
    )


async def _check_domain(request: Request, pending_notice: str) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    view, response = _load_domain_by_path(request, identity)
    if response is not None:
        return response
    if not _can_check(identity, view):
        return _error_page(request, 403, "You cannot check this domain.")
    _, response = _domain_revision(request, form, view.revision)
    if response is not None:
        return response
    service = _service(request.app.state)
    if service is None:
        return _error_page(
            request, 503, "Domain setup is not available right now."
        )
    try:
        updated = await run_in_threadpool(
            service.check, _domain_actor(identity), view.id,
        )
    except Problem as exc:
        return _domain_action_error(request, identity, view, exc)
    notice = pending_notice
    summary = _primary(updated).summary
    if summary == Summary.CONNECTED:
        notice = "" if updated.setup is not None else "connected"
    elif summary == Summary.READY_TO_CONNECT:
        notice = "ready"
    elif summary == Summary.NEEDS_ATTENTION:
        notice = "checked"
    return _redirect_domain(request, updated.id, notice)


@router.post(_LIST_PATH + "/{domain_id}/connect")
async def workspace_domain_connect(request: Request) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    view, response = _load_domain_by_path(request, identity)
    if response is not None:
        return response
    if not view.can_connect:
        return _error_page(request, 403, _CREATOR_ONLY)
    if view.setup is not None and form.get("confirm") != "switch":
        return _render_detail(
            request, identity, view, 422, message="Confirm that you want to switch this address.",
        )
    revision, response = _domain_revision(request, form, view.revision)
    if response is not None:
        return response
    service = _service(request.app.state)
    if service is None:
        return _error_page(
            request, 503, "Domain setup is not available right now."
        )
    try:
        updated = await run_in_threadpool(
            service.connect,
            _domain_actor(identity), view.id, revision,
        )
    except Problem as exc:
        return _domain_action_error(request, identity, view, exc)
    notice = "connection-pending"
    if _primary(updated).summary == Summary.CONNECTED:
        notice = "connected"
    return _redirect_domain(request, updated.id, notice)


@router.post(_LIST_PATH + "/{domain_id}/disconnect")
async def workspace_domain_disconnect(request: Request) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    view, response = _load_domain_by_path(request, identity)
    if response is not None:
        return response
    if not view.can_disconnect:
        return _error_page(
            request, 403, "You cannot disconnect this domain."
        )
    _, response = _domain_revision(request, form, view.revision)
    if response is not None:
        return response
    if form.get("confirm") != "disconnect":
        return _render_detail(
            request, identity, view, 200,
            disconnect=_confirm(view),
        )
    summary = _primary(view).summary
    canceled = summary in (
        Summary.WAITING_FOR_DNS, Summary.CONNECTING,
    )
    service = _service(request.app.state)
    if service is None:
        return _error_page(
            request, 503, "Domain setup is not available right now."
        )
    try:
        updated = await run_in_threadpool(
            service.disconnect,
            _domain_actor(identity), view.id, view.revision,
        )
    except Problem as exc:
        return _domain_action_error(request, identity, view, exc)
    notice = "disconnected"
    if canceled:
        notice = "connection-canceled"
    return _redirect_domain(request, updated.id, notice)


@router.post(_LIST_PATH + "/{domain_id}/remove")
async def workspace_domain_remove(request: Request) -> Response:
    identity, form, response = await _begin_action(request)
    if response is not None:
        return response
    view, response = _load_domain_by_path(request, identity)
    if response is not None:
        return response
    if not view.can_remove or (view.setup is None and not _is_owner(identity)):
        return _error_page(
            request, 403, "Only the person who registered this domain can remove it."
        )
    _, response = _domain_revision(request, form, view.revision)
    if response is not None:
        return response
    if form.get("confirm") != "remove":
        return _render_detail(
            request, identity, view, 200, remove=_confirm(view)
        )
    service = _service(request.app.state)
    if service is None:
        return _error_page(
            request, 503, "Domain setup is not available right now."
        )
    try:
        await run_in_threadpool(
            service.remove,
            _domain_actor(identity), view.id, view.revision,
        )
    except Problem as exc:
        return _domain_action_error(request, identity, view, exc)
    return _redirect_domain_list(request, "removed")


# ---------------------------------------------------------------------------
# Page projections
# ---------------------------------------------------------------------------


def _empty_host() -> HostnameView:
    return HostnameView(
        hostname="",
        role=Role.PRIMARY,
        is_root=False,
        summary=Summary.VERIFY_OWNERSHIP,
        verified=False,
        verified_at=None,
        serving=False,
        https=PublicState(),
    )


def _primary(view: DomainView) -> HostnameView:
    for host in view.hostnames:
        if host.role == Role.PRIMARY:
            return host
    if view.hostnames:
        return view.hostnames[0]
    return _empty_host()


def _has_redirect(view: DomainView) -> bool:
    return any(host.role == Role.REDIRECT for host in view.hostnames)


def _status(summary: Summary) -> str:
    return {
        Summary.VERIFY_OWNERSHIP: DOMAIN_STATUS_DRAFT,
        Summary.OWNERSHIP_VERIFIED: DOMAIN_STATUS_VERIFIED,
        Summary.PREPARING_HTTPS: DOMAIN_STATUS_PREPARING,
        Summary.READY_TO_CONNECT: DOMAIN_STATUS_READY,
        Summary.WAITING_FOR_DNS: DOMAIN_STATUS_WAITING,
        Summary.CONNECTING: DOMAIN_STATUS_CONNECTING,
        Summary.CONNECTED: DOMAIN_STATUS_CONNECTED,
        Summary.NEEDS_ATTENTION: DOMAIN_STATUS_ATTENTION,
        Summary.DISCONNECTING: DOMAIN_STATUS_DISCONNECTING,
    }.get(summary, DOMAIN_STATUS_DRAFT)


def _hosts(view: DomainView) -> list[DomainHostView]:
    return [
        DomainHostView(
            name=host.hostname,
            role=host.role.value,
            status=_status(host.summary),
            https=host.https.certificate_active,
            passed=host.serving,
            last_checked=host.last_checked_at,
        )
        for host in view.hostnames
    ]


def _summary(view: DomainView) -> DomainSummaryView:
    primary = _primary(view)
    target = view.target
    return DomainSummaryView(
        id=view.id,
        primary=primary.hostname,
        status=_status(primary.summary),
        attention=_attention(view),
        last_checked=primary.last_checked_at,
        hosts=tuple(_hosts(view)),
        app_name=target.name if target is not None else "",
        app_public=target.public if target is not None else False,
        app_available=target.available if target is not None else False,
    )


def _detail_data(
    state, identity: Identity, view: DomainView, csrf: str
) -> DomainDetailData:
    owner = _is_owner(identity)
    primary = _primary(view)
    setup = view.setup
    manage_dns = view.can_set_dns_provider if setup is not None else owner
    ownership_records = _ownership_records(view, manage_dns)
    data = DomainDetailData(
        chrome=_signed_in_chrome(state, identity, csrf),
        csrf_token=csrf,
        workspace_name=_workspace_name(identity.workspace),
        personal=_is_personal(identity.workspace),
        is_owner=owner,
        id=view.id,
        primary=primary.hostname,
        hosts=tuple(_hosts(view)),
        status=_status(primary.summary),
        revision=view.revision,
        provisioning_available=view.provisioning_available,
        workspace_allowed=bool(getattr(view, "workspace_allowed", True)),
        paused=bool(getattr(view, "paused", False)),
        connection_requested=view.connection_requested,
        removing=view.removing,
        progress_version=_progress_version(view),
        dns_provider=setup.provider if setup else view.dns_provider.value,
        last_checked=primary.last_checked_at or view.setup_checked_at,
        ownership=_ownership_check(view),
        https=_https_check(view),
        routing=_routing_check(view),
        provider=_provider_check(view),
        attention=_attention(view),
        can_verify_now=manage_dns and view.can_verify,
        can_prepare_now=view.can_prepare,
        can_connect_now=view.can_connect,
        can_disconnect=view.can_disconnect,
        can_remove=manage_dns and view.can_remove,
        can_set_dns_provider=manage_dns and view.can_set_dns_provider,
        primary_is_root=primary.is_root,
        www_requested=_has_redirect(view),
        ownership_records=tuple(ownership_records),
        app_first=setup is not None,
        setup_expired=view.setup_expired,
        hostname_claimed=view.hostname_claimed,
        dns_zone=setup.zone if setup else "",
        routing_state=setup.routing_state if setup else "",
        previous_cname=setup.previous_cname if setup and manage_dns else "",
    )
    if view.target is not None:
        created_by_me = (
            view.target.creator_id != 0
            and view.target.creator_id == identity.user.id
        )
        address = _app_address(state, identity, view.target.app_id)
        data.app = DomainAppView(
            id=view.target.app_id,
            name=view.target.name,
            url=address[0] if address is not None else "",
            creator_email=address[1] if address is not None else "",
            public=view.target.public,
            available=view.target.available,
            created_by_me=created_by_me,
        )
    if setup is None and (view.can_prepare or view.can_connect):
        data.eligible_apps = tuple(_eligible_apps(state, identity))
    data.can_select_app = (
        view.can_connect and data.app is not None and data.app.created_by_me
    ) or (view.can_prepare and bool(data.eligible_apps))
    data.can_check = (
        view.provisioning_available and _can_check(identity, view)
    )
    if manage_dns or data.can_select_app:
        seen: set[tuple[str, str, str, str]] = set()
        https_records: list[DNSRecordView] = []
        provider_records: list[DNSRecordView] = []
        routing_records: list[DNSRecordView] = []
        for instruction in primary.https.instructions:
            key = (
                instruction.purpose.value,
                instruction.type,
                instruction.name,
                instruction.value,
            )
            if key in seen:
                continue
            seen.add(key)
            record = _record(instruction)
            if instruction.purpose == InstructionPurpose.CERTIFICATE_VALIDATION:
                https_records.append(record)
            elif instruction.purpose == InstructionPurpose.HOSTNAME_VALIDATION:
                provider_records.append(record)
        if primary.routing is not None:
            routing_records.append(
                replace(
                    _record(primary.routing),
                    proxy="DNS only",
                    note=(
                        "Use DNS only if your provider offers a proxy setting."
                    ),
                    passed=primary.serving,
                    status="Connected" if primary.serving else "Waiting",
                )
            )
        if setup is not None:
            data.ownership_records = tuple(_zone_record(r, setup.zone) for r in ownership_records)
            https_records = [_zone_record(r, setup.zone) for r in https_records]
            provider_records = [_zone_record(r, setup.zone) for r in provider_records]
            routing_records = [_zone_record(r, setup.zone) for r in routing_records]
            if data.routing_uses_alias:
                routing_records = [replace(r, type="ALIAS", name="") for r in routing_records]
        data.https_records = tuple(https_records)
        data.provider_records = tuple(provider_records)
        data.routing_records = tuple(routing_records)
    return data


def _zone_record(record: DNSRecordView, zone: str) -> DNSRecordView:
    name = "@" if record.full_name == zone else record.full_name.removesuffix("." + zone)
    return replace(record, name=name)


def _app_address(
    state, identity: Identity, app_id: str
) -> tuple[str, str] | None:
    try:
        app = catalog.get_app(state.database, _dashboard_actor(identity), app_id)
    except catalog.AppNotFound:
        return None
    with state.database.read() as session:
        creator = session.get(models.User, app.creator_id)
        email = creator.email if creator is not None else ""
    return _native_url(state.config, app.origin), email


def _eligible_apps(state, identity: Identity) -> list[DomainAppView]:
    with state.database.read() as session:
        rows, _ = _list_apps(session, _dashboard_actor(identity), "", 100)
    out: list[DomainAppView] = []
    for app in rows:
        if app.creator_id != identity.user.id:
            continue
        out.append(
            DomainAppView(
                id=app.id,
                name=app.name,
                url=_native_url(state.config, app.origin),
                creator_email=identity.user.email,
                public=bool(app.public),
                available=_availability(app) == "running",
                created_by_me=True,
            )
        )
    return out


def _record(instruction) -> DNSRecordView:
    return DNSRecordView(
        purpose=instruction.purpose.value,
        type=instruction.type,
        name=instruction.name,
        full_name=instruction.full_name,
        value=instruction.value,
        ttl=instruction.ttl,
        status="Waiting",
    )


def _ownership_records(
    view: DomainView, owner: bool
) -> list[DNSRecordView]:
    if not owner or not view.claim.name or not view.claim.value:
        return []
    passed = view.claim.verified
    return [
        DNSRecordView(
            purpose="ownership",
            type="TXT",
            name=relative_dns_name(view.claim.name),
            full_name=view.claim.name,
            value=view.claim.value,
            ttl="Auto",
            passed=passed,
            status="Verified" if passed else "Waiting",
            note="Keep this record while the domain is connected.",
        )
    ]


def _ownership_check(view: DomainView) -> DomainCheckView:
    if view.claim.verified:
        return DomainCheckView(
            state=DOMAIN_CHECK_PASSED, last_checked=view.claim.verified_at
        )
    primary = _primary(view)
    if primary.verified:
        return DomainCheckView(
            state=DOMAIN_CHECK_PASSED, last_checked=primary.verified_at
        )
    if primary.last_checked_at is not None:
        return DomainCheckView(
            state=DOMAIN_CHECK_FAILED, last_checked=primary.last_checked_at
        )
    return DomainCheckView(state=DOMAIN_CHECK_UNKNOWN)


def _https_check(view: DomainView) -> DomainCheckView:
    primary = _primary(view)
    if primary.https.certificate_active:
        return DomainCheckView(
            state=DOMAIN_CHECK_PASSED,
            last_checked=primary.last_checked_at,
        )
    if primary.https.phase in (
        PublicPhase.NEEDS_ATTENTION, PublicPhase.UNAVAILABLE,
    ):
        return DomainCheckView(
            state=DOMAIN_CHECK_FAILED,
            last_checked=primary.last_checked_at,
            detail=_reason(primary.https.reason),
        )
    if primary.https.phase in (
        PublicPhase.PREPARING, PublicPhase.PENDING_DNS,
    ):
        state = DOMAIN_CHECK_PENDING
    else:
        state = DOMAIN_CHECK_UNKNOWN
    return DomainCheckView(
        state=state, last_checked=primary.last_checked_at
    )


def _routing_check(view: DomainView) -> DomainCheckView:
    primary = _primary(view)
    if (
        primary.summary != Summary.CONNECTED
        and view.connection_requested
        and primary.routing_error is not None
    ):
        state = DOMAIN_CHECK_FAILED
        if primary.routing_error == Code.ROUTE_UNAVAILABLE:
            state = DOMAIN_CHECK_PENDING
        return DomainCheckView(
            state=state,
            last_checked=primary.last_checked_at,
            detail=_routing_reason(primary.routing_error),
        )
    detail = ""
    if primary.summary == Summary.CONNECTED:
        state = DOMAIN_CHECK_PASSED
    elif primary.summary in (
        Summary.WAITING_FOR_DNS, Summary.CONNECTING,
    ):
        state = DOMAIN_CHECK_PENDING
    elif primary.summary == Summary.NEEDS_ATTENTION:
        state = DOMAIN_CHECK_FAILED
        detail = _reason(primary.https.reason)
    else:
        state = DOMAIN_CHECK_UNKNOWN
    return DomainCheckView(
        state=state, last_checked=primary.last_checked_at, detail=detail
    )


def _provider_check(view: DomainView) -> DomainCheckView:
    primary = _primary(view)
    if primary.https.hostname_active:
        return DomainCheckView(
            state=DOMAIN_CHECK_PASSED,
            last_checked=primary.last_checked_at,
        )
    if primary.https.phase in (
        PublicPhase.NEEDS_ATTENTION, PublicPhase.UNAVAILABLE,
    ):
        return DomainCheckView(
            state=DOMAIN_CHECK_FAILED,
            last_checked=primary.last_checked_at,
            detail=_reason(primary.https.reason),
        )
    if primary.https.phase in (
        PublicPhase.PREPARING, PublicPhase.PENDING_DNS,
    ):
        state = DOMAIN_CHECK_PENDING
    else:
        state = DOMAIN_CHECK_UNKNOWN
    return DomainCheckView(
        state=state, last_checked=primary.last_checked_at
    )


def _attention(view: DomainView) -> str:
    if view.removing:
        for host in view.hostnames:
            if host.summary == Summary.NEEDS_ATTENTION:
                return (
                    "Easley could not finish removing this domain. Contact "
                     "your Easley operator. New traffic remains blocked."
                )
        return ""
    for host in view.hostnames:
        if host.summary != Summary.NEEDS_ATTENTION:
            continue
        if view.connection_requested and host.routing_error is not None:
            return _routing_reason(host.routing_error)
        if view.target is not None and not view.target.available:
            return (
                "The selected app is unavailable. Ask its creator to start or "
                "deploy it from the dashboard."
            )
        text = _reason(host.https.reason)
        if text:
            return text
        return (
            "Easley could not confirm this domain's checks. Try again later, "
            "or contact your Easley operator."
        )
    return ""


def _routing_reason(code: Code | None) -> str:
    return {
        Code.ROUTE_MISSING: (
            "Easley could not find a public website address for this hostname. "
            "Add the routing record shown, then allow time for DNS to update."
        ),
        Code.ROUTE_MISMATCH: (
            "This hostname is not reaching the expected Easley connection. "
            "Compare its DNS records with the routing records shown. If they "
             "match, contact your Easley operator to check the hosting setup; you do "
            "not need an API token or server access."
        ),
        Code.ROUTE_UNAVAILABLE: (
            "Easley could not finish the connection check. Keep the current "
            "records in place; Easley will try again."
        ),
    }.get(code, "")


def _reason(reason: PublicReason) -> str:
    return {
        PublicReason.AWAITING_DNS: (
            "DNS has not updated yet. Keep the displayed records in place and "
            "check again."
        ),
        PublicReason.CERTIFICATE_VALIDATION: (
            "The certificate authority could not validate the displayed records "
            "yet. Check each name and value, then check again."
        ),
        PublicReason.CERTIFICATE_AUTHORITY_BLOCKED: (
            "A CAA record blocks the certificate authority. Ask your DNS "
            "administrator to allow the certificate authority, or contact your "
            "Easley operator."
        ),
        PublicReason.PROVIDER_BLOCKED: (
            "The domain service blocked this hostname. Contact your Easley "
            "operator."
        ),
        PublicReason.PROVIDER_MOVED: (
            "This hostname was moved to another provider. Contact your Easley "
            "operator."
        ),
        PublicReason.PROVIDER_INACTIVE: (
            "The domain registration is inactive. Check the DNS records, or "
            "remove and add the domain again."
        ),
        PublicReason.PROVIDER_UNAVAILABLE: (
            "Easley could not reach the domain service. Try again later."
        ),
        PublicReason.AWAITING_PROVIDER: (
            "Easley is waiting for the domain service to finish this step."
        ),
    }.get(reason, "")


def _confirm(view: DomainView) -> DomainActionConfirm:
    app = view.target.name if view.target is not None else ""
    return DomainActionConfirm(primary=_primary(view).hostname, app_name=app)


def _progress_version(view: DomainView) -> str:
    """Hash visible state and instructions without check timestamps."""

    def host(h: HostnameView) -> dict[str, object]:
        return {
            "hostname": h.hostname,
            "role": h.role.value,
            "is_root": h.is_root,
            "summary": h.summary.value,
            "verified": h.verified,
            "serving": h.serving,
            "https": {
                "phase": h.https.phase.value,
                "reason": h.https.reason.value,
                "hostname_active": h.https.hostname_active,
                "certificate_active": h.https.certificate_active,
                "instructions": [
                    {
                        "purpose": item.purpose.value,
                        "type": item.type,
                        "name": item.name,
                        "full_name": item.full_name,
                        "value": item.value,
                        "ttl": item.ttl,
                    }
                    for item in h.https.instructions
                ],
            },
            "routing": (
                None
                if h.routing is None
                else {
                    "purpose": h.routing.purpose.value,
                    "type": h.routing.type,
                    "name": h.routing.name,
                    "full_name": h.routing.full_name,
                    "value": h.routing.value,
                    "ttl": h.routing.ttl,
                }
            ),
            "routing_error": (
                h.routing_error.value if h.routing_error is not None else ""
            ),
        }

    target = None
    if view.target is not None:
        target = {
            "app_id": view.target.app_id,
            "name": view.target.name,
            "public": view.target.public,
            "available": view.target.available,
            "creator_id": view.target.creator_id,
            "exists": view.target.exists,
        }
    payload = {
        "id": view.id,
        "revision": view.revision,
        "dns_provider": view.dns_provider.value,
        "claim": {
            "name": view.claim.name,
            "value": view.claim.value,
            "expires_at": (
                view.claim.expires_at.isoformat()
                if view.claim.expires_at is not None
                else ""
            ),
            "verified": view.claim.verified,
        },
        "target": target,
        "hostnames": [host(item) for item in view.hostnames],
        "provisioning_available": view.provisioning_available,
        "connection_requested": view.connection_requested,
        "removing": view.removing,
        "can_set_dns_provider": view.can_set_dns_provider,
        "can_verify": view.can_verify,
        "can_prepare": view.can_prepare,
        "can_connect": view.can_connect,
        "can_disconnect": view.can_disconnect,
        "can_remove": view.can_remove,
        "setup_expired": view.setup_expired,
        "hostname_claimed": view.hostname_claimed,
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), default=str
    ).encode()
    return hashlib.sha256(encoded).hexdigest()
