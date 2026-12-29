"""Route app origins and stream requests to a verified loopback release.

The gateway matches a stored native origin label or custom hostname exactly.
It checks app sessions and keys through :mod:`easley_core.identity.handoff`
and forwards traffic only to a release marked as running.

``server.py`` owns the control routes and mounts this gateway for app hosts.
Reserved ``/__easley/`` paths are never proxied; supply their handlers through
:class:`ReservedHooks`. The gateway never trusts a listening port on its own: a
missing release, a fail-closed runtime observation or an invalid port returns an
Easley error instead of reaching the app.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Literal
from urllib.parse import quote, unquote_to_bytes, urlencode, urlsplit, urlunsplit

import httpx
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .activity import (
    AUTH_APP_KEY, AUTH_PUBLIC, AUTH_SESSION, ActivityEvent, is_static_asset_request, request_event,
)
from .config import Config
from .identity.credentials import Identity, hash_secret, new_token, utcnow
from .identity.handoff import (
    AppKeyIdentity,
    authorize_app_key,
    custom_domain_session,
    native_origin_session,
    valid_handoff_path,
)
from .store.database import Database
from .store.models import App, CustomDomain, CustomDomainGroup
from .web.renderer import Renderer

__all__ = [
    "APP_KEY_HEADER",
    "APP_UNAVAILABLE",
    "BLOCKS_PREFIX",
    "DOMAIN_PROBE_PATH",
    "ENTER_PATH",
    "PLATFORM_CACHE_CONTROL",
    "RESERVED_PREFIX",
    "CustomBinding",
    "Gateway",
    "HostRoute",
    "ReservedContext",
    "ReservedHooks",
    "ServingDecision",
    "custom_domain_binding",
    "is_reserved_path",
    "is_workspace_blocks_path",
    "normalize_hostname",
    "serving_decision",
]

APP_KEY_HEADER = "X-Easley-App-Key"
APP_UNAVAILABLE = "This app is temporarily unavailable. Please try again."
PLATFORM_CACHE_CONTROL = "private, no-cache, no-store"

ENTER_PATH = "/__easley/enter"
BLOCKS_PREFIX = "/__easley/blocks/v1"
RESERVED_PREFIX = "/__easley/"
DOMAIN_PROBE_PATH = "/__easley/domain-check"

SITE_COOKIE = "easley_site"
HANDOFF_COOKIE = "easley_handoff"
HANDOFF_COOKIE_TTL = 300

PROXY_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MIN_PROXY_PORT = 1024
PROXY_TIMEOUT = httpx.Timeout(connect=5.0, read=None, write=30.0, pool=5.0)
CUSTOM_EVIDENCE_TTL = timedelta(hours=24)
_CUSTOM_CONNECT_INTENT = "connect"
_CUSTOM_ROLE_PRIMARY = "primary"
_CUSTOM_ROLE_WWW = "www"

# Runtime outcome values that make the serving decision fail closed.
_FAIL_CLOSED_RUNTIME = frozenset({"mismatch", "unknown", "unavailable"})

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_HOSTING_PREFIXES = (
    "x-dokku-",
    "x-nginx-",
    "x-upstream-",
    "x-backend-",
)
_HOSTING_HEADERS = frozenset(
    {
        "server",
        "via",
        "x-powered-by",
        "x-runtime",
        "x-served-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    }
)
_SPECIAL_USE_SUFFIXES = (
    "localhost",
    "local",
    "internal",
    "invalid",
    "test",
    "example",
    "home.arpa",
    "onion",
)
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", re.ASCII)
_STOCK_PROXY_LIMIT = 16 << 10
_STOCK_PROXY_PAGE = re.compile(
    rb"\s*<html>\s*<head><title>[345]\d\d [^<]+</title></head>"
    rb"\s*<body>\s*<center><h1>[345]\d\d [^<]+</h1></center>"
    rb"\s*<hr><center>nginx(?:/[^<]+)?</center>\s*</body>\s*</html>"
    rb"\s*(?:<!--.*?-->\s*)*",
    re.IGNORECASE | re.DOTALL,
)


class _ProxyCookiePolicy(DefaultCookiePolicy):
    def set_ok(self, cookie, request) -> bool:
        return False


class _ProxyStream(StreamingResponse):
    def __init__(
        self, upstream: httpx.Response, headers: MutableHeaders, body: AsyncIterator[bytes],
    ) -> None:
        super().__init__(body, status_code=upstream.status_code, headers=headers)
        self._upstream = upstream

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self._upstream.aclose()


def note_activity_actor(request: Request, auth: str, user_id: int = 0, email: str = "") -> None:
    event: ActivityEvent | None = getattr(request.state, "hosted_activity", None)
    if event is not None:
        request.state.hosted_activity = replace(event, auth=auth, actor_user_id=user_id, actor_email=email)


class AppActivityMiddleware:
    """Record resolved app requests as they finish sending their response."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        started = time.monotonic()
        status = 0
        sent = 0

        async def measured_send(message: Message) -> None:
            nonlocal status, sent
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)
            if message["type"] == "http.response.body":
                sent += len(message.get("body", b""))

        try:
            await self._app(scope, receive, measured_send)
        finally:
            event = scope.get("state", {}).get("hosted_activity")
            if event is not None:
                scope["app"].state.activity.record(replace(
                    event, status=status or 500, bytes=sent,
                    duration_ms=int((time.monotonic() - started) * 1000),
                ))


@dataclass(frozen=True, slots=True)
class HostRoute:
    """One classified request host.

    ``kind`` is ``control`` for the dashboard host, ``native`` for an exact
    stored app label under ``SITE_DOMAIN``, ``custom`` for a hostname that must
    match a stored custom-domain row, and ``unknown`` otherwise.
    """

    kind: Literal["control", "native", "custom", "unknown"]
    host: str
    label: str = ""


@dataclass(frozen=True, slots=True)
class ServingDecision:
    """The one durable serving decision for an app, used before every proxy."""

    app_id: str
    name: str
    origin: str
    public: bool
    available: bool
    gone: bool
    active_version: int
    outcome: str
    message: str
    port: int


@dataclass(frozen=True, slots=True)
class CustomBinding:
    """One exact stored custom hostname and its registration state."""

    binding_id: str
    group_id: str
    hostname: str
    app_id: str
    role: str
    redirect_to: str
    workspace_id: int
    generation: int
    connected: bool
    serving: bool


@dataclass(frozen=True, slots=True)
class ReservedContext:
    """The app and binding observed when a reserved path is dispatched."""

    host: str
    app: App | None = None
    binding: CustomBinding | None = None


ReservedHandler = Callable[[Request, ReservedContext], Awaitable[Response]]


@dataclass(slots=True)
class ReservedHooks:
    """Handlers for Easley-owned app-origin paths.

    An omitted handler answers 404, so a reserved path never falls through to
    the app container.
    """

    enter: ReservedHandler | None = None
    workspace_blocks: ReservedHandler | None = None
    domain_probe: ReservedHandler | None = None


def serving_decision(app: App | None) -> ServingDecision:
    """Return the authoritative serving decision for one stored app row.

    The order and messages match ``apps.servingDecision``. A port is returned
    only for a verified running release; callers must still bound it before
    connecting.
    """
    if app is None or app.deleted_at is not None:
        return ServingDecision(
            app_id=app.id if app is not None else "",
            name=app.name if app is not None else "",
            origin=app.origin if app is not None else "",
            public=bool(app.public) if app is not None else False,
            available=False,
            gone=True,
            active_version=0,
            outcome="gone",
            message="deleted" if app is not None else "unknown app",
            port=0,
        )
    base = ServingDecision(
        app_id=app.id,
        name=app.name,
        origin=app.origin,
        public=bool(app.public),
        available=False,
        gone=False,
        active_version=0,
        outcome="",
        message="",
        port=0,
    )
    if app.desired == "deleted" or app.state == "deleting":
        return _settled(base, "pending", "deleting")
    if app.desired == "stopped" or app.state == "stopped":
        return _settled(base, "stopped", "stopped")
    if app.state in ("starting", "stopping", "deleting"):
        return _settled(base, "pending", "starting")
    if app.state == "failed":
        return _settled(base, "failed", "failed")
    base = replace(base, active_version=app.active_version)
    if app.runtime_outcome in _FAIL_CLOSED_RUNTIME:
        return _settled(base, "unavailable", "runtime unverified")
    if app.active_version <= 0 or not app.active_digest or app.port <= 0:
        return _settled(base, "unavailable", "no verified release")
    if app.active_version > app.current_version:
        return _settled(base, "failed", "release state mismatch")
    return replace(
        base, available=True, outcome="running", port=app.port
    )


def _settled(
    base: ServingDecision, outcome: str, message: str, *, gone: bool = False
) -> ServingDecision:
    return replace(
        base,
        available=outcome == "running",
        gone=gone,
        outcome=outcome,
        message=message,
    )


def is_workspace_blocks_path(path: str) -> bool:
    """Report whether a path belongs to the reserved workspace-record route."""
    return path == BLOCKS_PREFIX or path.startswith(BLOCKS_PREFIX + "/")


def is_reserved_path(path: str) -> bool:
    """Report whether Easley owns a path on an app origin."""
    return path == ENTER_PATH or path.startswith(RESERVED_PREFIX)


def normalize_hostname(raw: str) -> str | None:
    """Return the canonical stored form of a customer hostname.

    The check rejects URL syntax, IP literals, single labels, special-use names
    and malformed labels. Installed bindings are stored in this form.
    """
    host = raw.strip()
    if not host or len(host) > 1024:
        return None
    if "://" in host or any(char in host for char in "/\\?#@"):
        return None
    if any(char in host for char in " \t\r\n%[]:"):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    host = host.removesuffix(".")
    if not host or host.endswith("."):
        return None
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if len(ascii_host) > 253 or "." not in ascii_host:
        return None
    try:
        ipaddress.ip_address(ascii_host)
        return None
    except ValueError:
        pass
    labels = ascii_host.split(".")
    for label in labels:
        if not label or len(label) > 63 or _LABEL_RE.fullmatch(label) is None:
            return None
    if any(
        ascii_host == suffix or ascii_host.endswith("." + suffix)
        for suffix in _SPECIAL_USE_SUFFIXES
    ):
        return None
    if labels[-1].isdigit():
        return None
    return ascii_host


def custom_domain_binding(
    database: Database, hostname: str, now: datetime
) -> CustomBinding | None:
    """Read one exact verified custom binding and its fresh route evidence."""
    with database.read() as session:
        domain = session.execute(
            select(CustomDomain).where(
                CustomDomain.hostname == hostname,
                CustomDomain.verified_at.is_not(None),
            )
        ).scalar_one_or_none()
        if domain is None:
            return None
        group = session.get(CustomDomainGroup, domain.group_id)
        if group is None:
            return None
        hosts = session.execute(
            select(CustomDomain)
            .where(CustomDomain.group_id == group.id)
            .order_by(CustomDomain.role.desc(), CustomDomain.id)
        ).scalars().all()
        app = session.get(App, group.app_id) if group.app_id else None
        return _binding_from_rows(domain, group, hosts, app, now)


def _binding_from_rows(
    domain: CustomDomain,
    group: CustomDomainGroup,
    hosts: list[CustomDomain],
    app: App | None,
    now: datetime,
) -> CustomBinding:
    redirect_to = ""
    if domain.role == _CUSTOM_ROLE_WWW:
        for host in hosts:
            if host.role == _CUSTOM_ROLE_PRIMARY:
                redirect_to = host.hostname
                break
    app_exists = (
        app is not None
        and app.deleted_at is None
        and app.desired != "deleted"
        and app.workspace_id == group.workspace_id
    )
    app_runnable = (
        app_exists and app.desired == "running" and app.state == "running"
    )
    evidence_at = _parse_timestamp(domain.serving_evidence_at)
    fresh_evidence = (
        evidence_at is not None
        and evidence_at <= now
        and evidence_at + CUSTOM_EVIDENCE_TTL > now
        and domain.serving_evidence_generation == group.generation
    )
    connected = bool(
        domain.verified_at
        and group.verified_at
        and group.removed_at is None
        and group.intent == _CUSTOM_CONNECT_INTENT
        and group.app_id
        and app_exists
        and fresh_evidence
    )
    return CustomBinding(
        binding_id=domain.id,
        group_id=group.id,
        hostname=domain.hostname,
        app_id=group.app_id or "",
        role=domain.role or "",
        redirect_to=redirect_to,
        workspace_id=domain.workspace_id,
        generation=group.generation,
        connected=connected,
        serving=connected and app_runnable,
    )


class Gateway:
    """Serve exact native and custom app origins with a streaming proxy."""

    def __init__(
        self,
        config: Config,
        database: Database,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        hooks: ReservedHooks | None = None,
        now: Callable[[], datetime] | None = None,
        renderer: Renderer | None = None,
    ) -> None:
        self._config = config
        self._database = database
        self._transport = transport
        self._hooks = hooks or ReservedHooks()
        self._now = now or utcnow
        self._renderer = renderer or Renderer()
        self._client: httpx.AsyncClient | None = None

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            raise RuntimeError("The app gateway serves HTTP requests only")
        request = Request(scope, receive)
        response = await self.serve(request)
        await response(scope, receive, send)

    async def aclose(self) -> None:
        """Close the shared outbound client."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def classify(self, host_header: str) -> HostRoute:
        """Classify one Host header without trusting any origin text."""
        host = _host_without_port(host_header)
        control = _control_host(self._config)
        if host == control or (
            self._config.is_dev and host in ("localhost", "127.0.0.1")
        ):
            return HostRoute("control", host)
        suffix = "." + self._config.site_domain
        if host.endswith(suffix):
            label = host[: -len(suffix)]
            if not label or "." in label:
                return HostRoute("unknown", host)
            if self._app_by_origin(label) is not None:
                return HostRoute("native", host, label)
            return HostRoute("unknown", host)
        # Installed custom registrations keep routing even when the shared
        # provider credentials have not been configured on this installation.
        custom = normalize_hostname(host)
        if custom is not None:
            return HostRoute("custom", custom)
        return HostRoute("unknown", host)

    async def serve(
        self, request: Request, route: HostRoute | None = None
    ) -> Response:
        """Serve one request on a classified app origin."""
        if route is None:
            route = await run_in_threadpool(self.classify, request.headers.get("host", ""))
        if route.kind == "native":
            return await self._serve_native(request, route)
        if route.kind == "custom":
            return await self._serve_custom(request, route)
        return self._not_found()

    async def _serve_native(self, request: Request, route: HostRoute) -> Response:
        app = await run_in_threadpool(self._app_by_origin, route.label)
        if app is None:
            return self._not_found()
        self._note_app(request, app)
        path = request.scope["path"]
        context = ReservedContext(host=route.host, app=app)
        if path == ENTER_PATH:
            return await self._reserved(request, self._hooks.enter, context)
        if is_workspace_blocks_path(path):
            return await self._reserved(request, self._hooks.workspace_blocks, context)
        if path.startswith(RESERVED_PREFIX):
            return self._not_found()
        key_values = request.headers.getlist(APP_KEY_HEADER)
        if key_values:
            return await self._serve_key(request, app, key_values, binding=None)
        token = request.cookies.get(self._cookie_name(SITE_COOKIE), "")
        identity = await run_in_threadpool(
            self._native_identity, token, app
        )
        if identity is not None:
            note_activity_actor(request, AUTH_SESSION, identity.user.id, identity.user.email)
        return await self._serve_authorized(
            request,
            app,
            binding=None,
            access_workspace=identity.workspace.id if identity is not None else None,
            vary_key=False,
        )

    async def _serve_custom(self, request: Request, route: HostRoute) -> Response:
        path = request.scope["path"]
        host = route.host
        if path == DOMAIN_PROBE_PATH:
            return await self._reserved(
                request,
                self._hooks.domain_probe,
                ReservedContext(host=host),
            )
        binding = await run_in_threadpool(
            custom_domain_binding, self._database, host, self._now()
        )
        if binding is None or not _same_host(binding.hostname, host):
            return self._not_found()
        if not binding.connected or not binding.app_id or binding.generation <= 0:
            return self._not_found()
        if binding.redirect_to:
            if is_workspace_blocks_path(path):
                return self._not_found()
            if not await run_in_threadpool(
                self._custom_redirect_still_serving, binding
            ):
                return self._not_found()
            return self._redirect_custom(request, binding)
        app = await run_in_threadpool(self._app_by_id, binding.app_id)
        if app is None or app.workspace_id != binding.workspace_id:
            return self._not_found()
        self._note_app(request, app)
        context = ReservedContext(host=host, app=app, binding=binding)
        if path == ENTER_PATH:
            return await self._reserved(request, self._hooks.enter, context)
        if is_workspace_blocks_path(path):
            return await self._reserved(request, self._hooks.workspace_blocks, context)
        if path.startswith(RESERVED_PREFIX):
            return self._not_found()
        if not binding.serving:
            return self._unavailable(request, path, status_code=503)
        key_values = request.headers.getlist(APP_KEY_HEADER)
        if key_values:
            return await self._serve_key(request, app, key_values, binding=binding)
        token = request.cookies.get(self._cookie_name(SITE_COOKIE), "")
        identity = await run_in_threadpool(
            self._custom_identity, token, binding
        )
        if identity is not None:
            note_activity_actor(request, AUTH_SESSION, identity.user.id, identity.user.email)
        return await self._serve_authorized(
            request,
            app,
            binding=binding,
            access_workspace=identity.workspace.id if identity is not None else None,
            vary_key=False,
        )

    async def _serve_key(
        self,
        request: Request,
        app: App,
        values: list[str],
        *,
        binding: CustomBinding | None,
    ) -> Response:
        if (
            len(values) != 1
            or not values[0]
            or any(char in values[0] for char in " \t\r\n,")
        ):
            return _app_key_error(401, "Invalid app key.")
        if _path_anomalous(request):
            return _app_key_error(403, "This key is not valid for this path.")
        identity: AppKeyIdentity | None = await run_in_threadpool(
            authorize_app_key,
            self._database,
            app_id=app.id,
            key=values[0],
            now=self._now(),
        )
        if identity is None:
            return _app_key_error(401, "This app key is invalid or expired.")
        note_activity_actor(request, AUTH_APP_KEY, identity.user.id, identity.user.email)
        return await self._serve_authorized(
            request,
            app,
            binding=binding,
            access_workspace=identity.user.workspace_id,
            vary_key=True,
        )

    async def _serve_authorized(
        self,
        request: Request,
        app: App,
        *,
        binding: CustomBinding | None,
        access_workspace: int | None,
        vary_key: bool,
    ) -> Response:
        decision = await run_in_threadpool(self._serving_decision_by_id, app.id)
        if decision is None or decision.gone:
            return self._not_found()
        if not decision.public:
            if access_workspace is None:
                return self._start_handoff(request, app, binding)
            if access_workspace != app.workspace_id:
                return self._error(403, "You do not have access to this app.")
        elif access_workspace is None:
            note_activity_actor(request, AUTH_PUBLIC)
        if binding is not None:
            if not await run_in_threadpool(
                self._binding_still_connected, binding
            ):
                return self._not_found()
        if (
            not decision.public
            and not vary_key
            and request.method not in SAFE_METHODS
            and request.headers.getlist("origin") != [self._app_origin(app, binding)]
        ):
            return self._error(403, "This request must come from the app's own page.")
        if not decision.available:
            return self._unavailable(request, request.scope["path"], status_code=503)
        if request.method not in PROXY_METHODS:
            return _method_not_allowed()
        if decision.port < MIN_PROXY_PORT or decision.port > 65535:
            return self._unavailable(request, request.scope["path"], status_code=503)
        return await self._proxy(request, decision.port, vary_key=vary_key)

    async def _reserved(
        self,
        request: Request,
        handler: ReservedHandler | None,
        context: ReservedContext,
    ) -> Response:
        if handler is None:
            return self._not_found()
        return await handler(request, context)

    def _note_app(self, request: Request, app: App) -> None:
        path = request.scope["path"]
        if is_workspace_blocks_path(path):
            path = f"{BLOCKS_PREFIX}/<records>"
        if not is_static_asset_request(request.method, path):
            request.state.hosted_activity = request_event(
                created_at=self._now(), workspace_id=app.workspace_id,
                app_id=app.id, name=app.name, method=request.method, path=path,
            )

    def _redirect_custom(
        self, request: Request, binding: CustomBinding
    ) -> Response:
        if request.headers.getlist(APP_KEY_HEADER):
            return _app_key_error(401, "This credential is not valid here.")
        if normalize_hostname(binding.redirect_to) != binding.redirect_to:
            return self._not_found()
        if _same_host(binding.redirect_to, binding.hostname):
            return self._not_found()
        if request.method not in ("GET", "HEAD"):
            return _method_not_allowed("GET, HEAD")
        if request.scope["path"].startswith(RESERVED_PREFIX):
            return self._not_found()
        target = (
            f"{self._config.serving_scheme}://{binding.redirect_to}"
            f"{_request_uri(request)}"
        )
        response = Response(status_code=301, headers={"location": target})
        _platform_headers(response.headers)
        return response

    def _start_handoff(
        self, request: Request, app: App, binding: CustomBinding | None
    ) -> Response:
        plain = new_token()
        next_path = _request_uri(request)
        if not valid_handoff_path(next_path):
            next_path = "/"
        if binding is None:
            query = urlencode(
                {
                    "app_id": app.id,
                    "origin": app.origin,
                    "binding": hash_secret(plain),
                    "next": next_path,
                }
            )
        else:
            query = urlencode(
                {
                    "domain_id": binding.binding_id,
                    "generation": str(binding.generation),
                    "binding": hash_secret(plain),
                    "next": next_path,
                }
            )
        response = Response(
            status_code=302,
            headers={"location": f"{self._config.base_url}/enter?{query}"},
        )
        _append_cookie(
            response,
            self._cookie_name(HANDOFF_COOKIE),
            plain,
            max_age=HANDOFF_COOKIE_TTL,
            http_only=True,
            secure=not self._config.is_dev,
        )
        if request.cookies.get(self._cookie_name(SITE_COOKIE), ""):
            _append_cookie(
                response,
                self._cookie_name(SITE_COOKIE),
                "",
                max_age=0,
                http_only=True,
                secure=not self._config.is_dev,
            )
        _platform_headers(response.headers)
        return response

    async def _proxy(
        self, request: Request, port: int, *, vary_key: bool
    ) -> Response:
        target = f"127.0.0.1:{port}"
        url = f"http://{target}{_escaped_path(request.scope['path'])}"
        raw_query = request.scope.get("query_string", b"")
        if raw_query:
            url += "?" + raw_query.decode("latin-1")
        headers = _forward_headers(request, target)
        client = self._client_for_request()
        # The outbound client is shared for connection pooling, but app response
        # cookies must never seed a later app request.
        client.cookies.clear()
        try:
            upstream_request = client.build_request(
                request.method,
                url,
                headers=headers,
                content=request.stream(),
            )
            upstream = await client.send(upstream_request, stream=True)
            client.cookies.clear()
        except httpx.HTTPError as exc:
            _log_proxy_failure(exc)
            return self._unavailable(
                request, request.scope["path"], status_code=502
            )
        response_headers = _response_headers(
            upstream,
            request,
            target,
            scheme=self._config.serving_scheme,
            vary_key=vary_key,
        )
        if request.method == "HEAD":
            await upstream.aclose()
            return Response(
                status_code=upstream.status_code,
                headers=response_headers,
                content=b"",
            )

        body = upstream.aiter_bytes()
        if upstream.status_code >= 300 and upstream.headers.get("content-type", "").startswith("text/html"):
            body = upstream.aiter_bytes(chunk_size=_STOCK_PROXY_LIMIT)
            try:
                prefix = await anext(body, b"")
            except httpx.HTTPError as exc:
                await upstream.aclose()
                _log_proxy_failure(exc)
                return self._unavailable(request, request.scope["path"], status_code=502)
            if _STOCK_PROXY_PAGE.fullmatch(prefix):
                await upstream.aclose()
                if upstream.status_code < 400:
                    return Response(status_code=upstream.status_code, headers=response_headers)
                return self._unavailable(
                    request, request.scope["path"], status_code=upstream.status_code,
                )
            body = _prepend(prefix, body)
        return _ProxyStream(upstream, response_headers, body)

    def _not_found(self) -> Response:
        response = Response(
            self._renderer.site_not_found(self._config.base_url), status_code=404, media_type="text/html",
        )
        _platform_headers(response.headers)
        return response

    def _error(self, status: int, message: str, *, head: bool = False) -> Response:
        body = b"" if head else self._renderer.error(message, self._config.base_url)
        response = Response(body, status_code=status, media_type="text/html")
        _platform_headers(response.headers)
        return response

    def _unavailable(self, request: Request, path: str, *, status_code: int) -> Response:
        wants_json = path == "/api" or path.startswith("/api/") or (
            "application/json" in request.headers.get("accept", "").lower()
        )
        head = request.method == "HEAD"
        if not wants_json:
            return self._error(status_code, APP_UNAVAILABLE, head=head)
        body = b"" if head else json.dumps({"error": APP_UNAVAILABLE}) + "\n"
        response = Response(body, status_code=status_code, media_type="application/json")
        _platform_headers(response.headers)
        return response

    def _client_for_request(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                transport=self._transport,
                timeout=PROXY_TIMEOUT,
                follow_redirects=False,
                trust_env=False,
                cookies=CookieJar(policy=_ProxyCookiePolicy()),
            )
        return self._client

    def _cookie_name(self, base: str) -> str:
        return base if self._config.is_dev else "__Host-" + base

    def _app_origin(self, app: App, binding: CustomBinding | None) -> str:
        if binding is not None:
            return f"{self._config.serving_scheme}://{binding.hostname}"
        return self._config.site_origin(app.origin)

    def _native_identity(self, token: str, app: App) -> Identity | None:
        return native_origin_session(
            self._database,
            token=token,
            host=app.origin,
            workspace_id=app.workspace_id,
            now=self._now(),
        )

    def _custom_identity(
        self, token: str, binding: CustomBinding
    ) -> Identity | None:
        return custom_domain_session(
            self._database,
            token=token,
            hostname=binding.hostname,
            binding_id=binding.binding_id,
            generation=binding.generation,
            now=self._now(),
        )

    def _app_by_origin(self, origin: str) -> App | None:
        with self._database.read() as session:
            return session.execute(
                select(App).where(
                    App.origin == origin, App.deleted_at.is_(None)
                )
            ).scalar_one_or_none()

    def _app_by_id(self, app_id: str) -> App | None:
        if not app_id:
            return None
        with self._database.read() as session:
            app = session.get(App, app_id)
            if app is None or app.deleted_at is not None:
                return None
            return app

    def _serving_decision_by_id(self, app_id: str) -> ServingDecision | None:
        app = self._app_by_id(app_id)
        if app is None:
            return None
        return serving_decision(app)

    def _binding_still_connected(self, expected: CustomBinding) -> bool:
        if not expected.app_id or expected.generation <= 0:
            return False
        current = custom_domain_binding(
            self._database, expected.hostname, self._now()
        )
        return bool(
            current is not None
            and current.connected
            and current.binding_id == expected.binding_id
            and current.generation == expected.generation
            and current.app_id == expected.app_id
            and _same_host(current.hostname, expected.hostname)
            and current.redirect_to == expected.redirect_to
        )

    def _custom_redirect_still_serving(self, expected: CustomBinding) -> bool:
        if (
            not expected.redirect_to
            or expected.generation <= 0
            or not expected.app_id
        ):
            return False
        now = self._now()
        current = custom_domain_binding(
            self._database, expected.hostname, now
        )
        if (
            current is None
            or not current.connected
            or current.binding_id != expected.binding_id
            or current.generation != expected.generation
            or current.redirect_to != expected.redirect_to
            or not _same_host(current.hostname, expected.hostname)
        ):
            return False
        primary = custom_domain_binding(
            self._database, expected.redirect_to, now
        )
        return bool(
            primary is not None
            and primary.connected
            and not primary.redirect_to
            and primary.generation == expected.generation
            and primary.app_id == expected.app_id
            and _same_host(primary.hostname, expected.redirect_to)
        )


async def _prepend(prefix: bytes, body: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    if prefix:
        yield prefix
    async for chunk in body:
        yield chunk


def _host_without_port(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):
        end = host.find("]")
        if end != -1:
            return host[1:end]
        return host
    if host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return host.removesuffix(".")


def _control_host(config: Config) -> str:
    return (urlsplit(config.base_url).hostname or "").lower()


def _same_host(first: str, second: str) -> bool:
    return first.casefold() == second.casefold()


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def _request_uri(request: Request) -> str:
    raw_path = request.scope.get("raw_path")
    if raw_path:
        path = raw_path.decode("latin-1")
    else:
        path = _escaped_path(request.scope["path"])
    raw_query = request.scope.get("query_string", b"")
    if raw_query:
        return f"{path}?{raw_query.decode('latin-1')}"
    return path


def _escaped_path(path: str) -> str:
    return quote(path, safe="/:@!$&'()*+,;=-._~")


def _platform_headers(
    headers: MutableHeaders, *, referrer_policy: str = "no-referrer"
) -> None:
    headers["x-content-type-options"] = "nosniff"
    headers["referrer-policy"] = referrer_policy
    headers["cache-control"] = PLATFORM_CACHE_CONTROL
    _add_vary(headers, "Cookie")


def _add_vary(headers: MutableHeaders, token: str) -> None:
    for value in headers.getlist("vary"):
        for part in value.split(","):
            if part.strip().casefold() == token.casefold():
                return
    headers.append("vary", token)


def _append_cookie(
    response: Response,
    name: str,
    value: str,
    *,
    max_age: int,
    http_only: bool,
    secure: bool,
) -> None:
    parts = [f"{name}={value}", "Path=/", f"Max-Age={max_age}"]
    if http_only:
        parts.append("HttpOnly")
    if secure:
        parts.append("Secure")
    parts.append("SameSite=Lax")
    response.headers.append("set-cookie", "; ".join(parts))


def _is_platform_cookie_name(name: str) -> bool:
    return name.removeprefix("__Host-").startswith("easley_")


def _strip_platform_cookies(values: list[str]) -> str:
    kept: list[str] = []
    for value in values:
        for part in value.split(";"):
            piece = part.strip()
            if not piece:
                continue
            name = piece.split("=", 1)[0].strip()
            if _is_platform_cookie_name(name):
                continue
            kept.append(piece)
    return "; ".join(kept)


def _forward_headers(request: Request, target: str) -> list[tuple[str, str]]:
    connection_tokens: set[str] = set()
    for value in request.headers.getlist("connection"):
        connection_tokens.update(
            token.strip().lower() for token in value.split(",") if token.strip()
        )
    out: list[tuple[str, str]] = []
    cookies: list[str] = []
    for name, value in request.headers.items():
        lower = name.lower()
        if lower in _HOP_BY_HOP or lower in connection_tokens:
            continue
        if lower in ("accept-encoding", APP_KEY_HEADER.lower(), "host"):
            continue
        if lower == "cookie":
            cookies.append(value)
            continue
        out.append((name, value))
    stripped = _strip_platform_cookies(cookies)
    if stripped:
        out.append(("cookie", stripped))
    out.append(("host", target))
    return out


def _response_headers(
    upstream: httpx.Response,
    request: Request,
    target: str,
    *,
    scheme: str,
    vary_key: bool,
) -> MutableHeaders:
    connection_tokens: set[str] = set()
    for value in upstream.headers.get_list("connection"):
        connection_tokens.update(
            token.strip().lower() for token in value.split(",") if token.strip()
        )
    host = request.headers.get("host") or _scope_host(request)
    headers = MutableHeaders()
    for name, value in upstream.headers.multi_items():
        lower = name.lower()
        if lower in _HOP_BY_HOP or lower in connection_tokens:
            continue
        if lower in (
            "cache-control",
            "content-encoding",
            "x-content-type-options",
            "referrer-policy",
        ):
            continue
        if lower == "content-length" and request.method != "HEAD":
            continue
        if lower in _HOSTING_HEADERS or lower.startswith(_HOSTING_PREFIXES):
            continue
        if lower == "set-cookie":
            cookie_name = value.split(";", 1)[0].split("=", 1)[0].strip()
            if _is_platform_cookie_name(cookie_name):
                continue
        if lower == "location":
            value = _rewrite_location(value, target, host, scheme)
        headers.append(name, value)
    # Same-origin form posts need a browser-supplied Origin.
    _platform_headers(headers, referrer_policy="same-origin")
    if vary_key:
        _add_vary(headers, APP_KEY_HEADER)
    return headers


def _rewrite_location(
    location: str, target: str, host: str, scheme: str
) -> str:
    try:
        parsed = urlsplit(location)
    except ValueError:
        return location
    if parsed.netloc != target:
        return location
    return urlunsplit(
        (scheme, host, parsed.path, parsed.query, parsed.fragment)
    )


def _scope_host(request: Request) -> str:
    server = request.scope.get("server")
    if server:
        return str(server[0])
    return ""


def _method_not_allowed(allow: str = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS") -> Response:
    response = Response(
        "method not allowed\n",
        status_code=405,
        headers={"allow": allow},
        media_type="text/plain",
    )
    _platform_headers(response.headers)
    return response


def _app_key_error(
    status: int, message: str, *, vary_key: bool = True
) -> Response:
    response = Response(
        json.dumps({"error": message}) + "\n",
        status_code=status,
        media_type="application/json",
    )
    _platform_headers(response.headers)
    if vary_key:
        _add_vary(response.headers, APP_KEY_HEADER)
    return response


def _path_anomalous(request: Request) -> bool:
    decoded = request.scope.get("path", "")
    raw = request.scope.get("raw_path")
    escaped = raw.decode("latin-1") if raw else decoded
    if "%" in escaped:
        if not _escaped_non_ascii_only(escaped):
            return True
        try:
            unescaped = unquote_to_bytes(escaped).decode("utf-8")
        except UnicodeDecodeError:
            return True
        if unescaped != decoded or _escaped_path_unsafe(unescaped):
            return True
    for character in escaped:
        if ord(character) < 0x20 or ord(character) == 0x7F or character == "\\":
            return True
    trimmed = decoded.removeprefix("/")
    if trimmed:
        for segment in trimmed.split("/"):
            if segment in (".", ".."):
                return True
    return False


def _escaped_non_ascii_only(escaped: str) -> bool:
    index = 0
    while index < len(escaped):
        if escaped[index] != "%":
            index += 1
            continue
        if index + 2 >= len(escaped):
            return False
        try:
            value = int(escaped[index + 1 : index + 3], 16)
        except ValueError:
            return False
        if value < 0x80:
            return False
        index += 3
    return True


def _escaped_path_unsafe(value: str) -> bool:
    if "\ufffd" in value:
        return True
    for character in value:
        if (
            character == "\\"
            or character == "%"
            or character.isspace()
            or not character.isprintable()
        ):
            return True
        if character in "\u2044\u2215\u29f8\uff0f\uff3c":
            return True
    return False


def _log_proxy_failure(exc: Exception) -> None:
    # Provider addresses and request content stay out of the diagnostic line.
    import logging

    logging.getLogger(__name__).warning(
        "application request failed; error_type=%s", type(exc).__name__
    )
