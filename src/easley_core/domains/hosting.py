"""Compose the custom-domain service and its reserved app-origin probe."""

import asyncio
import logging
from collections.abc import Callable
from urllib.parse import urlsplit

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response

from ..config import Config
from ..gateway import PLATFORM_CACHE_CONTROL, ReservedContext, serving_decision
from ..identity.credentials import utcnow
from ..mail import Message, Sender
from ..store.database import Database
from ..store.models import App
from .adapters import Cloudflare, CloudflareConfig, SystemDNS, pinned_route_transport
from .errors import Problem
from .route import HttpRouteVerifier
from .service import AppServing, DomainService
from .store import DomainStore

_LOG = logging.getLogger(__name__)


class _AppResolver:
    def __init__(self, database: Database) -> None:
        self._database = database

    def resolve_serving(self, app_id: str) -> AppServing:
        with self._database.read() as session:
            decision = serving_decision(session.get(App, app_id))
        return AppServing(
            app_id=app_id, name=decision.name, public=decision.public,
            available=decision.available, exists=not decision.gone,
        )


def prepare_domains(
    database: Database, config: Config, *, wake: Callable[[], None] | None = None,
    sender: Sender | None = None,
) -> tuple[DomainService, Cloudflare | None]:
    """Initialize the installed domain service before trusting custom host evidence."""
    custom = config.custom_domains
    resolver = SystemDNS()
    provider = (
        Cloudflare(CloudflareConfig(custom.zone_id, custom.api_token))
        if custom.configured else None
    )

    def notify_ready(recipient: str, hostname: str) -> None:
        if sender is None:
            return
        try:
            sender(Message(
                recipient=recipient,
                subject="Your Easley custom domain is ready",
                body=f"You can now open your app at https://{hostname}.\n\n"
                     f"Manage the connection in your Easley dashboard: {config.base_url}/dashboard/",
            ))
        except Exception:
            _LOG.warning("Custom domain ready email could not be delivered")

    try:
        service = DomainService(
            DomainStore(database), _AppResolver(database),
            provider=provider,
            dns=resolver,
            route_verifier=HttpRouteVerifier(
                resolver, utcnow, transport_factory=pinned_route_transport,
            ),
            routing_target=custom.routing_target,
            reserved_hosts=tuple(
                host for host in ("easley.internal", urlsplit(config.base_url).hostname, config.site_domain)
                if host and ":" not in host
            ),
            workspace_limit=custom.workspace_limit,
            installation_limit=custom.installation_limit,
            wake=wake,
            setup_dns=resolver,
            notify_ready=notify_ready if sender is not None else None,
        )
        service.initialize()
        return service, provider
    except BaseException:
        if provider is not None:
            provider.close()
        raise


async def maintain_domains(service: DomainService, stop: asyncio.Event, wake: asyncio.Event) -> None:
    """Run due domain work at startup, on control changes and every 30 seconds."""
    while not stop.is_set():
        try:
            await asyncio.to_thread(service.reconcile, stop.is_set)
        except Exception as error:
            _LOG.warning("Custom domain reconciliation incomplete: %s", type(error).__name__)
        if stop.is_set():
            break
        try:
            await asyncio.wait_for(wake.wait(), timeout=30)
        except TimeoutError:
            pass
        wake.clear()


async def domain_probe(request: Request, context: ReservedContext) -> Response:
    headers = {"Cache-Control": PLATFORM_CACHE_CONTROL, "Referrer-Policy": "no-referrer"}
    if request.method not in ("GET", "HEAD"):
        return PlainTextResponse("Method not allowed\n", 405, {**headers, "Allow": "GET, HEAD"})
    nonces = request.query_params.getlist("nonce")
    if len(nonces) != 1 or not 1 <= len(nonces[0]) <= 128:
        return PlainTextResponse("Not found\n", 404, headers)
    try:
        proof = await run_in_threadpool(
            request.app.state.domain_service.probe, context.host, nonces[0],
        )
    except Problem:
        return PlainTextResponse("Not found\n", 404, headers)
    if request.method == "HEAD":
        return Response(headers=headers, media_type="application/json")
    return JSONResponse(proof.as_dict(), headers=headers)
