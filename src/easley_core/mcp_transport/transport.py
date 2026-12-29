"""Stateless Streamable HTTP MCP transport at ``/mcp``.

The transport verifies the OAuth access token for the MCP resource before the
SDK sees the request, binds the caller identity to the ASGI scope and delegates
protocol handling to one stateless session manager. The session manager starts
with the application lifespan, so publish the router once and enter
:meth:`MCPTransport.run` while serving.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from ..activity import ActivitySink
from ..apps.history import HistoryService
from ..apps.publication import PublicationLimits, PublicationService
from ..apps.submissions import SubmissionService
from ..config import Config
from ..identity.oauth import OAuthService
from ..source import gitstore
from ..store.database import Database
from . import guidance
from .protocol import verify_identity
from .tools import Services, register_tools

if TYPE_CHECKING:
    from ..apps.hosting import Hosting

_LOG = logging.getLogger(__name__)

IMPLEMENTATION_NAME = "easley"
IMPLEMENTATION_VERSION = "0.4.0"
MAX_REQUEST_BODY = 24 << 20
METADATA_PATH = "/.well-known/oauth-protected-resource"
_ALLOWED_METHODS = ("GET", "POST", "DELETE")


class _BodyTooLarge(Exception):
    """The HTTP request body exceeded the MCP transport bound."""


class _Endpoint:
    """Bind the transport's ASGI callable for an exact-path route."""

    def __init__(self, transport: MCPTransport) -> None:
        self._transport = transport

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self._transport._asgi(scope, receive, send)


class MCPTransport:
    """One MCP endpoint with its FastAPI router and runnable session manager."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self._manager: StreamableHTTPSessionManager | None = None
        self._services: Services | None = None
        self.router = APIRouter()
        self.router.routes.append(
            Route(
                "/mcp",
                endpoint=_Endpoint(self),
                methods=list(_ALLOWED_METHODS),
                name="mcp",
            )
        )

    @asynccontextmanager
    async def run(
        self,
        database: Database,
        oauth: OAuthService,
        *,
        hosting: Hosting | None = None,
        submission: SubmissionService | None = None,
        publication: PublicationService | None = None,
        history: HistoryService | None = None,
        activity: ActivitySink | None = None,
    ) -> AsyncIterator[MCPTransport]:
        """Start the stateless session manager for the application lifespan.

        Pass the server's shared submission, publication and history services
        when they exist. Otherwise the transport uses the configured roots and
        the normal staged-source assembler.
        """
        if hosting is not None:
            submission = hosting.submissions
            publication = hosting.publication
            history = hosting.history
        if submission is None or publication is None:
            submission, publication = _default_services(self.config, database)
        if history is None:
            history = _default_history(self.config, database)
        self._services = Services(
            config=self.config,
            database=database,
            oauth=oauth,
            submission=submission,
            publication=publication,
            history=history,
            hosting=hosting,
            activity=activity,
        )
        sdk = Server(
            IMPLEMENTATION_NAME,
            version=IMPLEMENTATION_VERSION,
            instructions=guidance.APP_INSTRUCTIONS,
        )
        register_tools(sdk, self._services)
        manager = StreamableHTTPSessionManager(
            app=sdk,
            event_store=None,
            json_response=False,
            stateless=True,
            security_settings=TransportSecuritySettings(
                enable_dns_rebinding_protection=False
            ),
        )
        self._manager = manager
        try:
            async with manager.run():
                yield self
        finally:
            self._manager = None
            self._services = None

    async def _asgi(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        request = Request(scope, receive)
        if request.method not in _ALLOWED_METHODS:
            response = PlainTextResponse(
                "method not allowed\n",
                status_code=405,
                headers={"Allow": ", ".join(_ALLOWED_METHODS)},
            )
            await response(scope, receive, send)
            return
        manager = self._manager
        services = self._services
        if manager is None or services is None:
            response = PlainTextResponse(
                "MCP is not ready\n", status_code=503
            )
            await response(scope, receive, send)
            return

        token = _bearer_token(request)
        if token is None:
            await _challenge(scope, receive, send, self.config, "unauthorized")
            return
        status, identity = await run_in_threadpool(
            verify_identity,
            services.database,
            services.oauth,
            self.config,
            token,
        )
        if status != "ok" or identity is None:
            await _challenge(scope, receive, send, self.config, status)
            return
        scope.setdefault("state", {})["mcp_identity"] = identity

        received = 0
        started = False

        async def bounded_receive() -> dict[str, Any]:
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_REQUEST_BODY:
                    raise _BodyTooLarge()
            return message

        async def tracked_send(message: dict[str, Any]) -> None:
            nonlocal started
            if message.get("type") == "http.response.start":
                started = True
            await send(message)

        try:
            await manager.handle_request(scope, bounded_receive, tracked_send)
        except _BodyTooLarge:
            if not started:
                response = PlainTextResponse(
                    "Request body too large\n", status_code=413
                )
                await response(scope, receive, send)
        except Exception:  # noqa: BLE001 - transport boundary stays safe
            _LOG.exception("MCP transport failed")
            if not started:
                response = PlainTextResponse(
                    "MCP request failed\n", status_code=500
                )
                await response(scope, receive, send)


def _bearer_token(request: Request) -> str | None:
    values = request.headers.getlist("authorization")
    if len(values) != 1:
        return None
    fields = values[0].split()
    if len(fields) != 2 or fields[0].lower() != "bearer":
        return None
    return fields[1]


async def _challenge(
    scope: Scope,
    receive: Receive,
    send: Send,
    config: Config,
    status: str,
) -> None:
    metadata_url = config.base_url + METADATA_PATH
    if status == "insufficient_scope":
        header = (
            'Bearer error="insufficient_scope", scope="mcp", '
            f'resource_metadata="{metadata_url}"'
        )
        response = PlainTextResponse(
            "insufficient scope\n",
            status_code=403,
            headers={"WWW-Authenticate": header},
        )
    else:
        header = (
            'Bearer scope="mcp", '
            f'resource_metadata="{metadata_url}"'
        )
        response = PlainTextResponse(
            "invalid token\n",
            status_code=401,
            headers={"WWW-Authenticate": header},
        )
    await response(scope, receive, send)


def _default_services(
    config: Config, database: Database
) -> tuple[SubmissionService, PublicationService]:
    """Build the core services from configured roots when none are supplied."""
    sources = Path(config.sources_dir).absolute()
    staging = Path(config.submissions_dir).absolute()
    sources.mkdir(parents=True, mode=0o700, exist_ok=True)
    staging.mkdir(parents=True, mode=0o700, exist_ok=True)
    lock_root = staging / "locks"
    submission = SubmissionService(
        database, staging, limits=config.source_submission
    )
    publication = PublicationService(
        database,
        sources,
        git=gitstore.Store(sources),
        limits=PublicationLimits.from_source_limits(config.source_submission),
        lock_root=lock_root,
        source_assembler=submission.assemble_for_publication,
    )
    return submission, publication


def _default_history(config: Config, database: Database) -> HistoryService:
    """Build the read-only source history service from configured roots."""
    sources = Path(config.sources_dir).absolute()
    staging = Path(config.submissions_dir).absolute()
    sources.mkdir(parents=True, mode=0o700, exist_ok=True)
    staging.mkdir(parents=True, mode=0o700, exist_ok=True)
    return HistoryService(
        database,
        sources,
        git=gitstore.Store(sources),
        limits=config.source_submission,
        lock_root=staging / "locks",
    )


def build_mcp(config: Config) -> MCPTransport:
    """Create the MCP endpoint.

    Include ``transport.router`` in the FastAPI application, then enter
    ``async with transport.run(database, oauth, submission=..., publication=...)``
    inside the application lifespan.
    """
    return MCPTransport(config)
