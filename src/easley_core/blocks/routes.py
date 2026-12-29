"""Authorize same-origin workspace record requests on private app hosts."""

import json

from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from ..gateway import APP_KEY_HEADER, APP_UNAVAILABLE, PLATFORM_CACHE_CONTROL, ReservedContext
from ..activity import AUTH_SESSION
from ..gateway import note_activity_actor, serving_decision
from ..identity.credentials import new_token, utcnow
from ..identity.handoff import custom_domain_session, native_origin_session
from ..identity.http import InvalidForm, bounded_body, read_cookie
from ..store.models import App
from .api import WorkspaceBlocks
from .models import CustomDomainBinding, WorkspaceAppSession

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_MAX_BODY = 128 << 10


async def workspace_blocks(request: Request, context: ReservedContext) -> Response:
    state = request.app.state
    database, config = state.database, state.config
    app, binding = context.app, context.binding
    headers = {
        "Cache-Control": PLATFORM_CACHE_CONTROL,
        "Cross-Origin-Resource-Policy": "same-origin",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Vary": "Cookie, Origin",
    }

    def error(status: int, code: str, message: str) -> JSONResponse:
        request_id = "req_" + new_token()[:32]
        return JSONResponse(
            {"error": {
                "code": code, "message": message,
                "retryable": status >= 500, "request_id": request_id,
            }},
            status_code=status,
            headers={**headers, "X-Request-Id": request_id},
        )

    if request.headers.getlist(APP_KEY_HEADER):
        headers["Vary"] += ", " + APP_KEY_HEADER
        return error(401, "unauthorized", "This credential is not valid here.")
    if request.method not in _METHODS:
        headers["Allow"] = ", ".join(_METHODS)
        return error(405, "method_not_allowed", "This method is not supported here.")
    if app is None:
        return error(404, "app_not_found", "That app was not found.")

    expected_origin = (
        f"{config.serving_scheme}://{binding.hostname}"
        if binding is not None else config.site_origin(app.origin)
    )
    origins = request.headers.getlist("origin")
    fetch_sites = request.headers.getlist("sec-fetch-site")
    same_origin = origins == [expected_origin] or (request.method == "GET" and not origins)
    allowed_fetch_site = not fetch_sites or (
        len(fetch_sites) == 1 and fetch_sites[0].strip().lower() in ("", "same-origin", "none")
    )
    if not same_origin or not allowed_fetch_site:
        return error(403, "forbidden", "This request must come from the app's own page.")
    if request.method != "GET":
        media_types = request.headers.getlist("content-type")
        if len(media_types) != 1 or media_types[0].partition(";")[0].strip().lower() != "application/json":
            return error(415, "unsupported_media_type", "Send this request as application/json.")
    if binding is not None and not binding.serving:
        return error(503, "unavailable", APP_UNAVAILABLE)
    if app.public:
        return error(403, "forbidden", "Workspace data is available only through private apps.")

    token = read_cookie(config, request, "easley_site")
    scope_binding = None
    try:
        if binding is None:
            identity = await run_in_threadpool(
                native_origin_session, database, token=token, host=app.origin,
                workspace_id=app.workspace_id,
            )
        else:
            scope_binding = CustomDomainBinding(
                binding.binding_id, binding.group_id, binding.hostname, binding.app_id,
                binding.workspace_id, binding.generation, binding.serving, binding.redirect_to,
            )
            identity = await run_in_threadpool(
                custom_domain_session, database, token=token, hostname=binding.hostname,
                binding_id=binding.binding_id, generation=binding.generation,
            )
    except SQLAlchemyError:
        return error(503, "unavailable", APP_UNAVAILABLE)
    if identity is None or identity.workspace.id != app.workspace_id:
        return error(401, "unauthorized", "Sign in to this app to use workspace data.")
    note_activity_actor(request, AUTH_SESSION, identity.user.id, identity.user.email)

    def current_serving():
        with database.read() as session:
            return serving_decision(session.get(App, app.id))

    try:
        serving = await run_in_threadpool(current_serving)
    except SQLAlchemyError:
        return error(503, "unavailable", APP_UNAVAILABLE)
    if serving.gone:
        return error(404, "app_not_found", "That app was not found.")
    if not serving.available:
        return error(503, "unavailable", APP_UNAVAILABLE)
    if serving.public:
        return error(403, "forbidden", "Workspace data is available only through private apps.")

    body = None
    if request.method != "GET":
        try:
            raw = await bounded_body(request, _MAX_BODY)
        except InvalidForm:
            return error(413, "limit_exceeded", "This request exceeds an Easley limit.")
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            return error(400, "invalid_request", "The request body is not valid JSON for this endpoint.")
    handler = WorkspaceBlocks(
        database, app.workspace_id, identity.user.id,
        scope=WorkspaceAppSession(
            app.id, app.control_revision, identity.session.id,
            identity.session.host, utcnow, scope_binding,
        ),
    )
    try:
        result = await run_in_threadpool(
            handler.handle, request.method, request.url.path, request.query_params.multi_items(), body,
        )
    except SQLAlchemyError:
        return error(500, "internal_error", "Easley could not complete this request.")
    if result.allow:
        headers["Allow"] = result.allow
    if result.status >= 400:
        failure = result.payload["error"]
        return error(result.status, failure["code"], failure["message"])
    return JSONResponse(result.payload, status_code=result.status, headers=headers)
