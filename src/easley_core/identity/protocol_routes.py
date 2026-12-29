"""OAuth discovery and exchange HTTP adapters."""

import json
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import delete, select
from starlette.concurrency import run_in_threadpool

from ..membership import active_member_condition
from ..store.models import Session as SessionRow
from ..store.models import User, Workspace
from ..web.context import ConsentData, PageChrome
from ..workspace_policy import get_policy
from .browser_routes import render_sign_in
from .credentials import new_token, valid_csrf
from .http import (
    InvalidForm,
    bearer_token,
    bounded_body,
    csrf_for_session,
    current_identity,
    read_cookie,
    read_form,
    write_cookie,
)
from .oauth import (
    REQUEST_TTL,
    AuthorizationError,
    ConsentFlowError,
    OAuthError,
)

router = APIRouter()
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_EXCHANGE_BODY_LIMIT = 8 << 10


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _service(request: Request):
    return request.app.state.oauth


@router.api_route("/.well-known/oauth-protected-resource", methods=["GET", "HEAD"])
@router.api_route("/.well-known/oauth-protected-resource/mcp", methods=["GET", "HEAD"])
def mcp_metadata(request: Request):
    return _service(request).protected_resource_metadata()


@router.api_route("/.well-known/oauth-protected-resource/api", methods=["GET", "HEAD"])
def api_metadata(request: Request):
    return _service(request).api_protected_resource_metadata()


@router.api_route("/.well-known/oauth-authorization-server", methods=["GET", "HEAD"])
def authorization_server_metadata(request: Request):
    return _service(request).authorization_server_metadata()


@router.post("/oauth/register")
async def register_client(request: Request) -> JSONResponse:
    try:
        body = json.loads(await bounded_body(request, 1 << 20))
        if not isinstance(body, dict):
            raise InvalidForm("Expected a JSON object.")
    except (InvalidForm, ValueError, RecursionError):
        return JSONResponse(
            {"error": "invalid_client_metadata", "error_description": "malformed JSON body"},
            status_code=400,
            headers=_NO_STORE,
        )
    try:
        status, result = await run_in_threadpool(_service(request).register_client, body)
    except OAuthError as exc:
        return JSONResponse(exc.as_response(), status_code=exc.status, headers=_NO_STORE)
    return JSONResponse(result, status_code=status, headers=_NO_STORE)


@router.post("/oauth/token")
async def oauth_token(request: Request) -> JSONResponse:
    try:
        form = await read_form(request)
    except InvalidForm:
        return JSONResponse(
            {"error": "invalid_request", "error_description": "malformed form body"},
            status_code=400,
            headers=_NO_STORE,
        )
    try:
        tokens = await run_in_threadpool(_service(request).token, form)
    except OAuthError as exc:
        return JSONResponse(exc.as_response(), status_code=exc.status, headers=_NO_STORE)
    return JSONResponse(tokens.as_response(), headers=_NO_STORE)


def _callback(redirect: str, **parameters: str) -> RedirectResponse:
    parts = urlsplit(redirect)
    query = [
        pair for pair in parse_qsl(parts.query, keep_blank_values=True)
        if pair[0] not in parameters
    ]
    query.extend(parameters.items())
    return RedirectResponse(
        urlunsplit(parts._replace(query=urlencode(query))),
        status_code=302,
        headers=_NO_STORE,
    )


def _login_redirect(continuation: str) -> RedirectResponse:
    return RedirectResponse(
        "/login?" + urlencode({"return_to": continuation}), status_code=303, headers=_NO_STORE,
    )


def _pending_url(request_id: str) -> str:
    return "/oauth/authorize?" + urlencode({"signup_request": request_id})


def _consent_scope(config, resource: str, scope: str, client: str) -> tuple[str, str]:
    scopes = set(scope.split())
    if resource == config.mcp_resource:
        if "mcp" in scopes:
            return "", ""
        return "Offline access only", f"{client} cannot use Easley tools with this grant."
    manage = "apps:manage" in scopes
    read = manage or "apps:read" in scopes
    use = "apps:use" in scopes
    capabilities = []
    if read:
        capabilities.append("read the workspace's name, apps, current source and app status")
    if manage:
        capabilities.append("create apps, publish source and manage the apps you created")
    if use:
        capabilities.append("request access and send bounded requests, including writes, to apps")
    if manage:
        label = "API access with app management" + (" and app use" if use else "")
    elif read:
        label = "Read-only API access" + (" with app use" if use else "")
    else:
        label = "API access with app use"
    return label, f"{client} can {'; '.join(capabilities)}. It cannot reach another workspace or act as an operator."


def _connection_error(request: Request, status: int, message: str) -> HTMLResponse:
    app = request.app.state
    return HTMLResponse(app.renderer.error(message, app.config.base_url), status, headers=_NO_STORE)


def _consent(request: Request, pending, identity) -> HTMLResponse | RedirectResponse:
    app = request.app.state
    response = HTMLResponse(headers=_NO_STORE)
    csrf = csrf_for_session(app.database, app.config, request, response, identity)
    if csrf is None:
        return _login_redirect(_pending_url(pending.id))
    redirect = urlsplit(pending.redirect_uri)
    client = redirect.hostname or "your client"
    label, note = _consent_scope(app.config, pending.resource, pending.scope, client)
    body = app.renderer.consent(ConsentData(
        chrome=PageChrome(
            title=f"Approve {client} connection — Easley",
            account_email=identity.user.email, account_csrf_token=csrf,
            account_is_admin=app.config.is_admin(identity.user.email), signed_in=True,
        ),
        csrf_token=csrf, request_id=pending.id, client_name=client,
        client_origin=f"{redirect.scheme}://{redirect.netloc}",
        workspace_name=identity.workspace.name or identity.workspace.domain,
        email=identity.user.email, scope_label=label, scope_note=note,
    ))
    response.body = response.render(body)
    response.headers["Content-Length"] = str(len(response.body))
    return response


@router.get("/oauth/authorize")
def authorize_get(request: Request):
    config = request.app.state.config
    service = _service(request)
    query = request.query_params
    browser_token = read_cookie(config, request, "easley_session")
    if "signup_request" in query:
        resumed = service.resume_authorization(
            request_id=query["signup_request"],
            cookie_token=read_cookie(config, request, "easley_oauth"),
            session_token=browser_token,
        )
        if resumed.outcome == "consent" and resumed.session is not None:
            return _consent(request, resumed.request, resumed.session)
        if resumed.outcome == "sign_in" and resumed.request is not None:
            return render_sign_in(request, _pending_url(resumed.request.id))
        response = _connection_error(request, 400, "This connection request has expired.")
        if resumed.outcome == "mismatch":
            write_cookie(config, response, "easley_oauth", "", 0)
        return response

    client_id = query.get("client_id", "")
    redirect_uri = query.get("redirect_uri", "")
    state = query.get("state", "")
    try:
        if query.get("response_type") != "code":
            service.authorize_client(client_id, redirect_uri)
            raise AuthorizationError(
                "invalid_request", "response_type must be code", redirect_uri=redirect_uri, state=state
            )
        started = service.begin_authorization(
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=query.get("code_challenge", ""),
            code_challenge_method=query.get("code_challenge_method", ""),
            scope=query.get("scope", ""),
            resource=query.get("resource", ""),
            session_token=browser_token,
        )
    except AuthorizationError as exc:
        return _callback(
            exc.redirect_uri, error=exc.code, error_description=exc.description,
            state=exc.state, iss=config.base_url,
        )
    except OAuthError:
        return _connection_error(request, 400, "Unknown OAuth client or redirect URI.")
    response = (
        _consent(request, started.request, started.session)
        if started.signed_in
        else render_sign_in(request, _pending_url(started.request.id))
    )
    write_cookie(
        config, response, "easley_oauth", started.cookie_token,
        int(REQUEST_TTL.total_seconds()),
    )
    return response


@router.post("/oauth/authorize")
async def authorize_post(request: Request):
    app = request.app.state
    try:
        form = await read_form(request)
    except InvalidForm:
        return _connection_error(request, 400, "Invalid form.")
    info = await run_in_threadpool(current_identity, app.database, app.config, request)
    if info is None:
        return _login_redirect("/dashboard/")
    csrf = read_cookie(app.config, request, "easley_csrf")
    if not valid_csrf(info, csrf, form.get("csrf", "")):
        return _connection_error(request, 403, "Invalid form. Reload and try again.")
    try:
        outcome = await run_in_threadpool(
            _service(request).decide,
            cookie_token=read_cookie(app.config, request, "easley_oauth"),
            request_id=form.get("request_id", ""),
            decision=form.get("decision", ""),
            session_token=read_cookie(app.config, request, "easley_session"),
        )
    except ConsentFlowError as error:
        response = _connection_error(request, 400, "This connection request has expired.")
        if error.kind == "mismatch":
            write_cookie(app.config, response, "easley_oauth", "", 0)
        return response
    params = {"state": outcome.state, "iss": outcome.iss}
    if outcome.code:
        params["code"] = outcome.code
    elif outcome.error:
        params.update(error=outcome.error, error_description=outcome.error_description)
    response = _callback(outcome.redirect_uri, **params)
    write_cookie(app.config, response, "easley_oauth", "", 0)
    if outcome.sign_out_session_id:
        def revoke() -> None:
            with app.database.write() as session:
                session.execute(delete(SessionRow).where(SessionRow.id == outcome.sign_out_session_id))

        await run_in_threadpool(revoke)
        write_cookie(app.config, response, "easley_session", "", 0)
        write_cookie(app.config, response, "easley_csrf", "", 0, http_only=False)
    return response


def api_error(status: int, code: str, message: str, headers=None) -> JSONResponse:
    request_id = "req_" + new_token()[:32]
    return JSONResponse(
        {
            "error": {
                "code": code,
                "message": message,
                "retryable": False,
                "request_id": request_id,
            }
        },
        status_code=status,
        headers={"X-Request-Id": request_id, **_NO_STORE, **(headers or {})},
    )


@router.post("/api/v1/auth/exchange")
async def exchange_api_handoff(request: Request) -> JSONResponse:
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/json":
        return api_error(
            415,
            "unsupported_media_type",
            "Send this request as application/json.",
        )
    try:
        raw = await bounded_body(request, _EXCHANGE_BODY_LIMIT)
    except InvalidForm:
        return api_error(
            413,
            "limit_exceeded",
            "That call exceeds a configured limit. Divide it into smaller calls.",
        )
    try:
        text = raw.decode("utf-8")
        decoder = json.JSONDecoder(
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
            object_pairs_hook=_unique_json_object,
        )
        start = len(text) - len(text.lstrip())
        payload, end = decoder.raw_decode(text, start)
    except (UnicodeError, ValueError, RecursionError):
        return api_error(
            400,
            "invalid_request",
            "The request body is not valid JSON for this endpoint.",
        )
    if (
        text[end:].strip()
        or not isinstance(payload, dict)
        or set(payload) != {"handoff_code"}
    ):
        return api_error(
            400,
            "invalid_request",
            "The request body is not valid JSON for this endpoint.",
        )
    handoff_code = payload.get("handoff_code")
    if not isinstance(handoff_code, str) or not handoff_code:
        return api_error(400, "invalid_request", "handoff_code is required.")
    try:
        tokens = await run_in_threadpool(
            _service(request).exchange_api_access, handoff_code
        )
    except OAuthError:
        return api_error(
            400,
            "invalid_request",
            "That handoff code is invalid or expired.",
        )
    request_id = "req_" + new_token()[:32]
    return JSONResponse(
        tokens.as_response(),
        headers={"X-Request-Id": request_id, **_NO_STORE},
    )


@router.get("/api/v1/me")
def api_me(request: Request) -> JSONResponse:
    config = request.app.state.config
    metadata_url = config.base_url + "/.well-known/oauth-protected-resource/api"
    token = bearer_token(request)
    access = _service(request).authenticate_access(token, resource=config.api_resource)
    if access is None:
        return api_error(
            401,
            "unauthorized",
            "A valid API bearer token is required.",
            {"WWW-Authenticate": f'Bearer resource_metadata="{metadata_url}"'},
        )
    if not {"apps:read", "apps:manage", "apps:use"}.intersection(access.scope.split()):
        return api_error(403, "insufficient_scope", "This token does not grant API app access.")
    with request.app.state.database.read() as session:
        result = session.execute(
            select(User, Workspace)
            .join(Workspace, User.workspace_id == Workspace.id)
            .where(
                User.id == access.user_id,
                active_member_condition(User.id),
            )
        ).one_or_none()
        if result is None:
            return api_error(401, "unauthorized", "A valid API bearer token is required.")
        user, workspace = result
        policy = get_policy(session, workspace)
    return JSONResponse(
        {
            "user": {"email": user.email},
            "workspace": {
                "id": str(workspace.id),
                "kind": workspace.kind if policy.scope == "standard" else "managed",
                "name": workspace.name,
                "domain": policy.admitted_domain or "",
                "host": workspace.host,
            },
            "auth": {
                "audience": access.resource,
                "scope": access.scope,
                "expires_at": datetime.fromisoformat(access.expires_at)
                .astimezone(UTC)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z"),
            },
        },
        headers={"X-Request-Id": "req_" + new_token()[:32], **_NO_STORE},
    )
