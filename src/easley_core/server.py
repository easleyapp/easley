"""Compose the control HTTP application."""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import literal, select
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from .activity import writer_from_config
from .api_routes import router as api_router
from .apps.executor import Provider
from .apps.hosting import prepare_hosting
from .apps.worker import dispatch_operations, maintain_source
from .blocks.routes import workspace_blocks
from .config import Config
from .domains.hosting import domain_probe, maintain_domains, prepare_domains
from .gateway import AppActivityMiddleware, Gateway, ReservedHooks
from .identity.admin import bootstrap_admins, configured_admin_emails
from .identity.app_routes import redeem, router as app_access_router
from .identity.browser_routes import router as browser_router
from .identity.oauth import OAuthService
from .identity.oauth_metadata import ClientMetadataResolver, default_client_metadata_resolver
from .identity.protocol_routes import router as protocol_router
from .limits import RateLimit, client_ip
from .mail import Message, Sender, make_sender
from .maintenance import installation_lock
from .mcp_transport import build_mcp
from .protocol_cors import protocol_cors
from .store.database import Database
from .web.activity_routes import router as activity_router
from .web.admin_routes import router as admin_router
from .web.dashboard_routes import router as dashboard_router
from .web.domain_routes import router as domain_router
from .web.public_routes import router as public_router
from .web.renderer import Renderer

_LOG = logging.getLogger(__name__)


def create_app(
    config: Config,
    *,
    metadata: ClientMetadataResolver | None = None,
    sender: Sender | None = None,
    app_transport: httpx.AsyncBaseTransport | None = None,
    app_provider: Provider | None = None,
) -> FastAPI:
    """Create the app and keep its SQLite pool within the server lifespan."""
    admins = configured_admin_emails(config.admin_emails)
    mcp = build_mcp(config)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as resources:
            installation = await run_in_threadpool(
                installation_lock.acquire,
                config.db_path,
                exclusive=False,
                protected_roots=(config.sources_dir, config.data_dir, config.submissions_dir),
            )
            # Registered first so LIFO unwinding closes the database before release.
            resources.callback(installation.release)
            database = await run_in_threadpool(Database, Path(config.db_path), initialize=True)
            resources.push_async_callback(run_in_threadpool, database.close)
            await run_in_threadpool(
                bootstrap_admins, database, admins, member_limit=config.workspace_member_limit,
            )
            app.state.database = database
            app.state.activity = writer_from_config(database, config)
            app.state.activity.start()
            resources.push_async_callback(run_in_threadpool, app.state.activity.aclose)
            app.state.hosting = await run_in_threadpool(
                prepare_hosting, database, config, provider=app_provider,
            )
            loop = asyncio.get_running_loop()
            wake_domains = asyncio.Event()
            app.state.sender = sender or make_sender(config)
            app.state.domain_service, domain_provider = await run_in_threadpool(
                prepare_domains, database, config,
                wake=lambda: loop.call_soon_threadsafe(wake_domains.set), sender=app.state.sender,
            )
            if domain_provider is not None:
                resources.push_async_callback(run_in_threadpool, domain_provider.close)
            app.state.renderer = Renderer(
                source_url=config.source_url,
                install_guide_url=config.install_guide_url,
            )
            app.state.gateway = Gateway(
                config,
                database,
                hooks=ReservedHooks(
                    enter=redeem, workspace_blocks=workspace_blocks, domain_probe=domain_probe,
                ),
                transport=app_transport,
                renderer=app.state.renderer,
            )
            resources.push_async_callback(app.state.gateway.aclose)
            app.state.config = config
            app.state.email_limit = RateLimit(config.rate_email_per_hour, 3600)
            app.state.password_ip_limit = RateLimit(10, 60, idle=600)
            app.state.password_email_limit = RateLimit(5, 60, idle=600)
            app.state.oauth = OAuthService(
                database,
                base_url=config.base_url,
                api_resource=config.api_resource,
                mcp_resource=config.mcp_resource,
                access_ttl=config.access_ttl,
                refresh_ttl=config.refresh_ttl,
                metadata=metadata or default_client_metadata_resolver(),
            )
            await resources.enter_async_context(
                mcp.run(database, app.state.oauth, hosting=app.state.hosting, activity=app.state.activity)
            )
            reset_mail: set[asyncio.Task[None]] = set()

            async def deliver(message: Message) -> None:
                try:
                    await run_in_threadpool(app.state.sender, message)
                except Exception:
                    _LOG.warning("Password-reset mail could not be delivered")

            def enqueue_reset(message: Message) -> None:
                if len(reset_mail) < 4:
                    task = asyncio.create_task(deliver(message))
                    reset_mail.add(task)
                    task.add_done_callback(reset_mail.discard)

            app.state.queue_password_reset = enqueue_reset
            worker = asyncio.create_task(
                dispatch_operations(app.state.hosting.executor, config.build_concurrency)
            )
            stop_maintenance = asyncio.Event()
            maintenance = [
                asyncio.create_task(maintain_source(
                    app.state.hosting.maintain_source, stop_maintenance,
                ))
            ]
            maintenance.append(asyncio.create_task(maintain_domains(
                app.state.domain_service, stop_maintenance, wake_domains,
            )))
            try:
                yield
            finally:
                worker.cancel()
                stop_maintenance.set()
                wake_domains.set()
                await asyncio.gather(worker, *maintenance, return_exceptions=True)
                if reset_mail:
                    _, unfinished = await asyncio.wait(reset_mail, timeout=15)
                    for task in unfinished:
                        task.cancel()

    app = FastAPI(
        title="Easley",
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
        redirect_slashes=False,
        lifespan=lifespan,
    )
    allowed_hosts = {urlsplit(config.base_url).hostname}
    if config.is_dev:
        allowed_hosts.update(("localhost", "127.0.0.1"))
    ip_limit = RateLimit(config.rate_ip_per_minute, 60)

    @app.middleware("http")
    async def route_control(request: Request, call_next):
        if not ip_limit.allow(client_ip(request, config)):
            return PlainTextResponse("too many requests\n", status_code=429)
        hosts = request.headers.getlist("host")
        if len(hosts) != 1 or any(character in hosts[0] for character in "/\\@?#, \t"):
            return PlainTextResponse("Page not found.\n", status_code=404)
        try:
            authority = urlsplit(f"//{hosts[0]}")
            authority.port
            hostname = authority.hostname
        except ValueError:
            hostname = None
        if not hostname:
            return PlainTextResponse("Page not found.\n", status_code=404)
        if hostname.removesuffix(".") not in allowed_hosts:
            gateway = request.app.state.gateway
            target = await run_in_threadpool(gateway.classify, hosts[0])
            return await gateway.serve(request, target)
        if request.headers.getlist("x-easley-app-key"):
            return JSONResponse(
                {"error": "This credential is not valid here."},
                status_code=401,
                headers={"Cache-Control": "no-store"},
            )
        response = await protocol_cors(request, call_next, config)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.include_router(protocol_router)
    app.include_router(browser_router)
    app.include_router(app_access_router)
    app.include_router(public_router)
    app.include_router(dashboard_router)
    app.include_router(admin_router)
    app.include_router(activity_router)
    app.include_router(domain_router)
    app.include_router(mcp.router)
    app.include_router(api_router)

    @app.api_route("/healthz", methods=["GET", "HEAD"], response_class=PlainTextResponse)
    def healthz(request: Request) -> PlainTextResponse:
        try:
            with request.app.state.database.read() as session:
                session.scalar(select(literal(1)))
        except SQLAlchemyError:
            return PlainTextResponse("unhealthy\n", status_code=503)
        return PlainTextResponse("ok\n")

    app.add_middleware(AppActivityMiddleware)
    return app
