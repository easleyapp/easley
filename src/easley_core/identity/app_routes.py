"""HTTP adapters for native and custom app-origin handoffs."""

import re
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from ..gateway import ReservedContext, custom_domain_binding
from ..store.models import App, CustomDomain
from .browser_routes import render_sign_in
from .credentials import utcnow
from .handoff import (
    HandoffError,
    consume_custom_handoff,
    consume_native_handoff,
    create_custom_handoff,
    create_native_handoff,
    valid_handoff_path,
)
from .http import SECURE_FORMS, current_identity, read_cookie, write_cookie

router = APIRouter()
_BINDING = re.compile(r"[0-9a-f]{64}")


@router.api_route("/enter", methods=["GET", "HEAD"])
def enter(request: Request):
    app = request.app.state
    db, config = app.database, app.config
    query = request.query_params
    proof = query.get("binding", "")
    next_path = query.get("next", "")
    identity = current_identity(db, config, request)

    def missing():
        if identity is None:
            return render_sign_in(request, "/dashboard/", error="Sign in to continue.")
        return PlainTextResponse("Page not found.\n", 404, headers=SECURE_FORMS)

    if not _BINDING.fullmatch(proof) or not valid_handoff_path(next_path):
        return missing()
    if "domain_id" in query or "generation" in query:
        domain_id = query.get("domain_id", "")
        generation = query.get("generation", "")
        with db.read() as session:
            hostname = session.scalar(
                select(CustomDomain.hostname).where(CustomDomain.id == domain_id)
            )
        binding = custom_domain_binding(db, hostname, utcnow()) if hostname else None
        if (
            binding is None or binding.binding_id != domain_id
            or not binding.serving or binding.redirect_to
            or str(binding.generation) != generation
        ):
            return missing()
        workspace_id = binding.workspace_id
        target = f"{config.serving_scheme}://{binding.hostname}"
    else:
        binding = None
        origin = query.get("origin", "")
        with db.read() as session:
            native = session.execute(
                select(App.workspace_id, App.origin).where(
                    App.id == query.get("app_id", ""),
                    App.origin == origin,
                    App.deleted_at.is_(None),
                    App.desired != "deleted",
                )
            ).one_or_none()
        if native is None:
            return missing()
        workspace_id = native.workspace_id
        target = config.site_origin(native.origin)
    if identity is None:
        return render_sign_in(request, f"/enter?{query}", error="Sign in to continue.")
    if identity.workspace.id != workspace_id:
        return PlainTextResponse("You do not have access to this app.\n", 403, headers=SECURE_FORMS)
    arguments = {
        "browser_binding_hash": proof,
        "path": next_path,
        "control_token": read_cookie(config, request, "easley_session"),
    }
    try:
        if binding is None:
            code = create_native_handoff(db, host=native.origin, **arguments)
        else:
            code = create_custom_handoff(
                db, binding_id=binding.binding_id, hostname=binding.hostname, **arguments
            )
    except HandoffError:
        return PlainTextResponse("App access is unavailable.\n", 503, headers=SECURE_FORMS)
    return RedirectResponse(
        target + "/__easley/enter?" + urlencode({"code": code}),
        status_code=303,
        headers=SECURE_FORMS,
    )


async def redeem(request: Request, context: ReservedContext) -> Response:
    if request.method not in ("GET", "HEAD"):
        return PlainTextResponse("Method not allowed.\n", 405, headers={"Allow": "GET, HEAD"})
    if context.app is None or not (code := request.query_params.get("code", "")):
        return PlainTextResponse("Page not found.\n", 404, headers=SECURE_FORMS)
    app = request.app.state
    config = app.config
    arguments = {
        "code": code,
        "browser_binding": read_cookie(config, request, "easley_handoff"),
        "session_ttl": config.session_ttl,
    }
    try:
        if context.binding is None:
            redeemed = await run_in_threadpool(
                consume_native_handoff, app.database, host=context.app.origin, **arguments
            )
        else:
            binding = context.binding
            redeemed = await run_in_threadpool(
                consume_custom_handoff,
                app.database,
                hostname=binding.hostname,
                binding_id=binding.binding_id,
                generation=binding.generation,
                **arguments,
            )
    except HandoffError:
        return RedirectResponse("/", status_code=303, headers=SECURE_FORMS)
    response = RedirectResponse(redeemed.path, status_code=303, headers=SECURE_FORMS)
    write_cookie(config, response, "easley_site", redeemed.token, int(config.session_ttl.total_seconds()))
    write_cookie(config, response, "easley_handoff", "", 0)
    return response
