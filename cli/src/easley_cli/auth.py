"""Context, token and OAuth state for the Easley CLI.

Access-token refresh acquires the private file lock before reloading the
token so concurrent commands see the latest credentials.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, TextIO
from urllib.parse import parse_qsl, urlencode, urlparse

from . import api
from .jsonio import (
    dumps_json,
    format_time,
    parse_time,
    utcnow,
)
from .privatefile import lock, read_private, write_private
from .transport import Transport, TransportError, UrllibTransport

DEFAULT_CONTEXT = "default"
HANDOFF_CONTEXT = "handoff"
EXPIRY_SKEW = timedelta(seconds=60)
CALLBACK_PATH = "/oauth/callback"
DEFAULT_SCOPES = [api.READ_SCOPE, api.ACTIVE_SCOPE]
MAX_METADATA_BODY = 64 << 10

_CONTEXT_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_OAUTH_CODE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def valid_context_name(name: str) -> bool:
    return bool(_CONTEXT_NAME.match(name or ""))


@dataclass
class Context:
    name: str
    server: str
    audience: str
    client_id: str = ""
    issuer: str = ""
    token_endpoint: str = ""
    resource_metadata: str = ""
    authorization_server_metadata: str = ""
    scopes: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime(1, 1, 1, tzinfo=UTC))

    @classmethod
    def from_mapping(cls, value: dict) -> "Context":
        return cls(
            name=str(value.get("name") or ""),
            server=str(value.get("server") or ""),
            audience=str(value.get("audience") or ""),
            client_id=str(value.get("client_id") or ""),
            issuer=str(value.get("issuer") or ""),
            token_endpoint=str(value.get("token_endpoint") or ""),
            resource_metadata=str(value.get("resource_metadata") or ""),
            authorization_server_metadata=str(
                value.get("authorization_server_metadata") or ""
            ),
            scopes=[str(item) for item in value.get("scopes") or []],
            created_at=parse_time(value.get("created_at")),
        )

    def to_mapping(self) -> dict:
        out: dict[str, Any] = {
            "name": self.name,
            "server": self.server,
            "audience": self.audience,
        }
        for key, value in (
            ("client_id", self.client_id),
            ("issuer", self.issuer),
            ("token_endpoint", self.token_endpoint),
            ("resource_metadata", self.resource_metadata),
            (
                "authorization_server_metadata",
                self.authorization_server_metadata,
            ),
        ):
            if value:
                out[key] = value
        out["scopes"] = list(self.scopes)
        out["created_at"] = format_time(self.created_at)
        return out


@dataclass
class Config:
    active: str = ""
    contexts: dict[str, Context] = field(default_factory=dict)

    def select(self, name: str = "") -> Context:
        chosen = name or self.active
        if not chosen:
            raise ValueError("no CLI context selected; run easley-cli login")
        context = self.contexts.get(chosen)
        if context is None:
            raise ValueError(
                f'context "{chosen}" does not exist; run easley-cli context list'
            )
        return context

    def put(self, context: Context) -> None:
        self.contexts[context.name] = context

    def remove(self, name: str) -> None:
        self.contexts.pop(name, None)
        if self.active == name:
            self.active = ""


@dataclass
class Tokens:
    server: str = ""
    audience: str = ""
    client_id: str = ""
    issuer: str = ""
    token_endpoint: str = ""
    resource_metadata: str = ""
    authorization_server_metadata: str = ""
    scopes: list[str] = field(default_factory=list)
    access_token: str = ""
    refresh_token: str = ""
    token_type: str = "Bearer"
    scope: str = ""
    expires_at: datetime = field(default_factory=lambda: datetime(1, 1, 1, tzinfo=UTC))
    email: str = ""
    workspace_id: str = ""
    workspace_kind: str = ""
    workspace_name: str = ""
    workspace_domain: str = ""
    workspace_host: str = ""

    @classmethod
    def from_mapping(cls, value: dict) -> "Tokens":
        return cls(
            server=str(value.get("server") or ""),
            audience=str(value.get("audience") or ""),
            client_id=str(value.get("client_id") or ""),
            issuer=str(value.get("issuer") or ""),
            token_endpoint=str(value.get("token_endpoint") or ""),
            resource_metadata=str(value.get("resource_metadata") or ""),
            authorization_server_metadata=str(
                value.get("authorization_server_metadata") or ""
            ),
            scopes=[str(item) for item in value.get("scopes") or []],
            access_token=str(value.get("access_token") or ""),
            refresh_token=str(value.get("refresh_token") or ""),
            token_type=str(value.get("token_type") or ""),
            scope=str(value.get("scope") or ""),
            expires_at=parse_time(value.get("expires_at")),
            email=str(value.get("email") or ""),
            workspace_id=str(value.get("workspace_id") or ""),
            workspace_kind=str(value.get("workspace_kind") or ""),
            workspace_name=str(value.get("workspace_name") or ""),
            workspace_domain=str(value.get("workspace_domain") or ""),
            workspace_host=str(value.get("workspace_host") or ""),
        )

    def to_mapping(self) -> dict:
        out: dict[str, Any] = {
            "server": self.server,
            "audience": self.audience,
        }
        for key, value in (
            ("client_id", self.client_id),
            ("issuer", self.issuer),
            ("token_endpoint", self.token_endpoint),
            ("resource_metadata", self.resource_metadata),
            (
                "authorization_server_metadata",
                self.authorization_server_metadata,
            ),
        ):
            if value:
                out[key] = value
        out["scopes"] = list(self.scopes)
        out["access_token"] = self.access_token
        if self.refresh_token:
            out["refresh_token"] = self.refresh_token
        out["token_type"] = self.token_type
        if self.scope:
            out["scope"] = self.scope
        out["expires_at"] = format_time(self.expires_at)
        for key, value in (
            ("email", self.email),
            ("workspace_id", self.workspace_id),
            ("workspace_kind", self.workspace_kind),
            ("workspace_name", self.workspace_name),
            ("workspace_domain", self.workspace_domain),
            ("workspace_host", self.workspace_host),
        ):
            if value:
                out[key] = value
        return out


def config_path(directory: Path) -> Path:
    return directory / "config.json"


def token_path(directory: Path, name: str) -> Path:
    return directory / "tokens" / f"{name}.json"


def load_config(directory: Path) -> Config:
    config = Config()
    try:
        data = read_private(config_path(directory))
    except FileNotFoundError:
        return config
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"parse CLI config: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("parse CLI config: expected an object")
    config.active = str(value.get("active") or "")
    contexts = value.get("contexts") or {}
    if not isinstance(contexts, dict):
        raise ValueError("parse CLI config: contexts must be an object")
    for name, entry in contexts.items():
        if not valid_context_name(name):
            raise ValueError(f'CLI config contains an invalid context name "{name}"')
        config.contexts[name] = Context.from_mapping(dict(entry or {}))
    return config


def save_config(directory: Path, config: Config) -> None:
    for name in config.contexts:
        if not valid_context_name(name):
            raise ValueError(f'invalid context name "{name}"')
    contexts = {
        name: config.contexts[name].to_mapping() for name in sorted(config.contexts)
    }
    write_private(
        config_path(directory),
        dumps_json({"active": config.active, "contexts": contexts}),
    )


def load_tokens(path: Path) -> Tokens:
    path.lstat()
    if path.is_symlink():
        raise ValueError("token file must not be a symlink")
    if not path.is_file():
        raise ValueError("token file must be a regular file")
    # Windows has no POSIX mode bits, so skip the mode check there.
    if os.name != "nt" and path.stat().st_mode & 0o777 != 0o600:
        raise ValueError("token file permissions must be 0600")
    try:
        value = json.loads(read_private(path))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"parse token file: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("parse token file: expected an object")
    return Tokens.from_mapping(value)


def save_tokens(path: Path, tokens: Tokens) -> None:
    write_private(path, dumps_json(tokens.to_mapping()))


def context_uses_oauth(context: Context, tokens: Tokens | None = None) -> bool:
    """Report whether a stored context carries OAuth client or refresh provenance."""
    if any(
        (
            context.client_id,
            context.issuer,
            context.token_endpoint,
            context.resource_metadata,
            context.authorization_server_metadata,
        )
    ):
        return True
    return tokens is not None and any(
        (
            tokens.refresh_token,
            tokens.client_id,
            tokens.issuer,
            tokens.token_endpoint,
            tokens.resource_metadata,
            tokens.authorization_server_metadata,
        )
    )


def exchange_handoff(
    transport: Transport | None,
    server: str,
    handoff_code: str,
    now: Callable[[], datetime] = utcnow,
) -> Tokens:
    """Exchange one MCP handoff code for a non-refreshable API grant."""
    base = api.normalize_server(server)
    if not handoff_code:
        raise ValueError("handoff code is required")
    grant = api.Client(base, None, transport).exchange_handoff(handoff_code)
    scopes = normalize_scope_list([grant.scope])
    if not scopes:
        raise ValueError("handoff grant contained no scope")
    for scope in scopes:
        if not valid_scope(scope):
            raise ValueError(f'invalid scope "{scope}"')
    try:
        expires_at = now() + timedelta(seconds=grant.expires_in)
    except OverflowError as exc:
        raise ValueError("handoff grant expires_in is too large") from exc
    return Tokens(
        server=base,
        audience=base + "/api",
        scopes=scopes,
        access_token=grant.access_token,
        refresh_token="",
        token_type="Bearer",
        scope=grant.scope.strip(),
        expires_at=expires_at,
    )


def _same(a: str, b: str) -> bool:
    return (a or "").strip().rstrip("/") == (b or "").strip().rstrip("/")


class TokenStore:
    """Load one context's grant and refresh it through its issuer."""

    def __init__(
        self,
        path: Path,
        server: str,
        audience: str = "",
        *,
        transport: Transport | None = None,
        now: Callable[[], datetime] = utcnow,
    ):
        self.path = path
        self.server = server
        self.audience = audience
        self.transport: Transport = transport or UrllibTransport()
        self.now = now
        self._lock = threading.Lock()

    def access_token(self) -> str:
        if not self.path:
            raise api.LoginRequired("login required: run easley-cli login")
        with lock(self.path):
            try:
                tokens = load_tokens(self.path)
            except FileNotFoundError:
                raise api.LoginRequired(
                    "login required: run easley-cli login"
                ) from None
            normalized = api.normalize_server(self.server)
            if tokens.server != normalized:
                raise api.LoginRequired(
                    "login required: stored credential belongs to a different"
                    " server; run easley-cli login"
                )
            audience = self.audience or normalized + "/api"
            if not _same(tokens.audience, audience):
                raise api.LoginRequired(
                    "login required: stored credential has a different audience;"
                    " run easley-cli login"
                )
            refresh_window = EXPIRY_SKEW if tokens.refresh_token else timedelta(0)
            if tokens.access_token and self.now() + refresh_window < tokens.expires_at:
                return tokens.access_token
            if not tokens.refresh_token:
                raise api.LoginRequired(
                    "login required: the access token expired;" " run easley-cli login"
                )
            if not (
                tokens.client_id
                and tokens.issuer
                and tokens.token_endpoint
                and tokens.audience
            ):
                raise api.LoginRequired(
                    "login required: the stored credential has no issuing"
                    " registration; run easley-cli login in this context to"
                    " replace it"
                )
            refreshed = refresh_tokens(tokens, self.transport, self.now)
            if not refreshed.refresh_token:
                refreshed.refresh_token = tokens.refresh_token
            if not refreshed.scopes:
                refreshed.scopes = tokens.scopes
            if not refreshed.server:
                refreshed.server = normalized
            for name in (
                "email",
                "workspace_id",
                "workspace_kind",
                "workspace_name",
                "workspace_domain",
                "workspace_host",
            ):
                setattr(refreshed, name, getattr(tokens, name))
            if not refreshed.access_token:
                raise api.LoginRequired(
                    "login required: the refresh response had no access token;"
                    " run easley-cli login"
                )
            save_tokens(self.path, refreshed)
            return refreshed.access_token


# OAuth helpers.


@dataclass
class Registration:
    client_id: str = ""
    issuer: str = ""
    audience: str = ""
    token_endpoint: str = ""
    resource_metadata: str = ""
    authorization_server_metadata: str = ""


@dataclass
class Discovery:
    resource: str
    resource_metadata_url: str
    issuer: str
    authorization_server_url: str
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str
    require_issuer: bool
    scopes_supported: list[str]


def normalize_scope_list(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        for scope in re.split(r"[\s,]+", value or ""):
            if not scope or scope in seen:
                continue
            seen.add(scope)
            out.append(scope)
    return out


def normalize_scopes(requested: list[str], fallback: list[str]) -> list[str]:
    scopes = normalize_scope_list(requested)
    if not scopes:
        scopes = normalize_scope_list(fallback)
    if not scopes:
        raise ValueError("at least one scope is required")
    for scope in scopes:
        if not valid_scope(scope):
            raise ValueError(f'invalid scope "{scope}"')
    return scopes


def valid_scope(scope: str) -> bool:
    if not scope:
        return False
    return all(0x21 <= ord(char) <= 0x7E and char not in '"\\' for char in scope)


def effective_scopes(raw: str, prior: list[str], narrowing: bool) -> list[str]:
    prior = normalize_scope_list(prior)
    if not (raw or "").strip():
        return prior
    following = normalize_scope_list([raw])
    if not prior:
        return following
    for scope in following:
        if scope not in prior:
            action = "refresh" if narrowing else "token"
            raise ValueError(
                f"{action} response expanded the grant with scope {scope!r}"
            )
    return following


def challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def random_value() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def _validate_absolute_url(raw: str, label: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise ValueError(f"{label} URL is missing")
    parts = urlparse(raw)
    if parts.scheme not in {"https", "http"}:
        raise ValueError(f"{label} URL must use HTTPS, or HTTP on a loopback host")
    if parts.username is not None or parts.query or parts.fragment:
        raise ValueError(
            f"{label} URL must not contain user information, a query or a fragment"
        )
    if not parts.hostname:
        raise ValueError(f"{label} URL must include a host")
    if parts.scheme == "http":
        host = parts.hostname
        if host != "localhost":
            try:
                import ipaddress

                if not ipaddress.ip_address(host).is_loopback:
                    raise ValueError(
                        f"{label} URL must use HTTPS, or HTTP on a loopback host"
                    )
            except ValueError:
                raise ValueError(
                    f"{label} URL must use HTTPS, or HTTP on a loopback host"
                ) from None
    return raw


def _validate_issuer_endpoint(raw: str, issuer: str, label: str) -> str:
    endpoint = _validate_absolute_url(raw, label)
    left = urlparse(endpoint)
    right = urlparse(issuer)
    if (left.scheme.lower(), left.netloc.lower()) != (
        right.scheme.lower(),
        right.netloc.lower(),
    ):
        raise ValueError(f"{label} must share the issuer's origin")
    return endpoint


def _client(transport: Transport | None) -> Transport:
    return transport or UrllibTransport()


def _fetch_json(transport: Transport | None, url: str) -> dict:
    response = _client(transport)(
        "GET",
        url,
        {"Accept": "application/json", "User-Agent": "easley-cli/1"},
        None,
        30.0,
    )
    if response.status != 200:
        raise ValueError(f"HTTP {response.status}")
    try:
        value = json.loads(response.body[:MAX_METADATA_BODY])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid metadata document") from exc
    return value if isinstance(value, dict) else {}


def _authorization_server_metadata_url(issuer: str) -> str:
    parts = urlparse(issuer)
    path = "/.well-known/oauth-authorization-server" + parts.path.rstrip("/")
    return parts._replace(path=path, params="", query="", fragment="").geturl()


def discover(transport: Transport | None, base: str) -> Discovery:
    resource = base + "/api"
    resource_url = base + "/.well-known/oauth-protected-resource/api"
    prm = _fetch_json(transport, resource_url)
    if not _same(str(prm.get("resource") or ""), resource):
        raise ValueError("resource metadata does not identify this API resource")
    servers = list(prm.get("authorization_servers") or [])
    if not servers:
        raise ValueError("resource metadata advertises no authorization server")
    issuer = _validate_absolute_url(str(servers[0]), "authorization server")
    metadata_url = _authorization_server_metadata_url(issuer)
    asm = _fetch_json(transport, metadata_url)
    if not _same(str(asm.get("issuer") or ""), issuer):
        raise ValueError(
            "authorization server metadata does not identify the discovered issuer"
        )
    response_types = list(asm.get("response_types_supported") or [])
    if "code" not in response_types:
        raise ValueError(
            "the authorization server does not support the code response type"
        )
    grants = list(asm.get("grant_types_supported") or [])
    if grants and "authorization_code" not in grants:
        raise ValueError(
            "the authorization server does not support the authorization code grant"
        )
    methods = list(asm.get("code_challenge_methods_supported") or [])
    if "S256" not in methods:
        raise ValueError("the authorization server does not support PKCE S256")
    auth_methods = list(asm.get("token_endpoint_auth_methods_supported") or [])
    if auth_methods and "none" not in auth_methods:
        raise ValueError("the authorization server does not accept public clients")
    authorization_endpoint = _validate_issuer_endpoint(
        str(asm.get("authorization_endpoint") or ""), issuer, "authorization endpoint"
    )
    token_endpoint = _validate_issuer_endpoint(
        str(asm.get("token_endpoint") or ""), issuer, "token endpoint"
    )
    registration_endpoint = ""
    if str(asm.get("registration_endpoint") or "").strip():
        registration_endpoint = _validate_issuer_endpoint(
            str(asm["registration_endpoint"]), issuer, "registration endpoint"
        )
    scopes = normalize_scope_list(list(prm.get("scopes_supported") or []))
    if not scopes:
        scopes = normalize_scope_list(list(asm.get("scopes_supported") or []))
    return Discovery(
        resource=resource,
        resource_metadata_url=resource_url,
        issuer=issuer,
        authorization_server_url=metadata_url,
        authorization_endpoint=authorization_endpoint,
        token_endpoint=token_endpoint,
        registration_endpoint=registration_endpoint,
        require_issuer=bool(asm.get("authorization_response_iss_parameter_supported")),
        scopes_supported=scopes,
    )


def register_client(
    transport: Transport | None, discovery: Discovery, redirect_uri: str
) -> str:
    if not discovery.registration_endpoint:
        raise ValueError(
            "the authorization server does not advertise dynamic client registration"
        )
    body = json.dumps(
        {
            "client_name": "easley-cli",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
        separators=(",", ":"),
    ).encode("utf-8")
    response = _client(transport)(
        "POST",
        discovery.registration_endpoint,
        {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "easley-cli/1",
        },
        body,
        30.0,
    )
    if response.status not in {200, 201}:
        raise ValueError(f"register the public client: HTTP {response.status}")
    try:
        value = json.loads(response.body[:MAX_METADATA_BODY])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("parse registration response") from exc
    client_id = str(value.get("client_id") or "").strip()
    if not client_id:
        raise ValueError("registration response contained no client_id")
    redirects = list(value.get("redirect_uris") or [])
    if redirects and redirect_uri not in redirects:
        raise ValueError("registration response did not include the requested callback")
    method = str(value.get("token_endpoint_auth_method") or "")
    if method and method.lower() != "none":
        raise ValueError("registration did not return a public client")
    return client_id


def authorization_url(
    endpoint: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    verifier: str,
    scopes: list[str],
    resource: str,
) -> str:
    parts = urlparse(endpoint)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": state,
            "code_challenge": challenge(verifier),
            "code_challenge_method": "S256",
            "resource": resource,
        }
    )
    return parts._replace(query=urlencode(sorted(query.items()))).geturl()


@dataclass
class LoginFlow:
    server: str
    transport: Transport | None = None
    scopes: list[str] = field(default_factory=list)
    reuse: Registration | None = None
    now: Callable[[], datetime] = utcnow
    discovery: Discovery | None = None
    redirect_uri: str = ""
    state: str = ""
    verifier: str = ""
    client_id: str = ""
    _code: str = ""

    def prepare(self, redirect_uri: str) -> str:
        base = api.normalize_server(self.server)
        scopes = normalize_scopes(self.scopes, DEFAULT_SCOPES)
        discovery = discover(self.transport, base)
        if discovery.scopes_supported:
            for scope in scopes:
                if scope not in discovery.scopes_supported:
                    raise ValueError(
                        f'the authorization server does not advertise scope "{scope}"'
                    )
        self.redirect_uri = redirect_uri
        self.scopes = scopes
        self.discovery = discovery
        self.state = random_value()
        self.verifier = random_value()
        client_id = ""
        if (
            self.reuse is not None
            and self.reuse.client_id
            and _same(self.reuse.issuer, discovery.issuer)
            and _same(self.reuse.audience, discovery.resource)
        ):
            client_id = self.reuse.client_id
        if not client_id:
            client_id = register_client(self.transport, discovery, redirect_uri)
        self.client_id = client_id
        return authorization_url(
            discovery.authorization_endpoint,
            client_id,
            redirect_uri,
            self.state,
            self.verifier,
            scopes,
            discovery.resource,
        )

    def auth_url(self) -> str:
        if self.discovery is None:
            raise RuntimeError("login flow is not prepared")
        return authorization_url(
            self.discovery.authorization_endpoint,
            self.client_id,
            self.redirect_uri,
            self.state,
            self.verifier,
            self.scopes,
            self.discovery.resource,
        )

    def callback(self, params: dict[str, str]) -> None:
        if self.discovery is None:
            raise RuntimeError("login flow is not prepared")
        if params.get("state") != self.state:
            raise ValueError("authorization callback state did not match the request")
        issuer = (params.get("iss") or "").strip()
        if not issuer:
            if self.discovery.require_issuer:
                raise ValueError("authorization callback did not identify its issuer")
        elif not _same(issuer, self.discovery.issuer):
            raise ValueError(
                f'authorization callback issuer "{issuer}" does not match the'
                " discovered issuer"
            )
        error = (params.get("error") or "").strip()
        if error:
            code = error if _OAUTH_CODE.fullmatch(error) else "error"
            raise ValueError("authorization was not completed: " + code)
        code = params.get("code") or ""
        if not code.strip():
            raise ValueError("authorization callback did not include a code")
        self._code = code

    def exchange(self) -> Tokens:
        if self.discovery is None:
            raise RuntimeError("login flow is not prepared")
        if not self._code:
            raise ValueError("authorization code is missing")
        form = {
            "grant_type": "authorization_code",
            "code": self._code,
            "redirect_uri": self.redirect_uri,
            "client_id": self.client_id,
            "code_verifier": self.verifier,
            "resource": self.discovery.resource,
        }
        token = _request_token(
            self.transport, self.discovery.token_endpoint, form, self.now
        )
        scopes = effective_scopes(str(token.get("scope") or ""), self.scopes, False)
        return Tokens(
            server=api.normalize_server(self.server),
            audience=self.discovery.resource,
            client_id=self.client_id,
            issuer=self.discovery.issuer,
            token_endpoint=self.discovery.token_endpoint,
            resource_metadata=self.discovery.resource_metadata_url,
            authorization_server_metadata=self.discovery.authorization_server_url,
            scopes=scopes,
            access_token=str(token.get("access_token") or ""),
            refresh_token=str(token.get("refresh_token") or ""),
            token_type="Bearer",
            scope=str(token.get("scope") or ""),
            expires_at=_expires_at(token.get("expires_in"), self.now),
        )


def login(
    flow: LoginFlow,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    timeout: float = 300.0,
    output: TextIO | None = None,
    ready: Callable[[str], None] | None = None,
) -> Tokens:
    """Run the loopback authorization-code flow.

    The caller supplies the flow; this function owns the one-shot loopback
    listener. No browser is launched.
    """
    import http.server
    import threading

    listener = http.server.HTTPServer((host, port), http.server.BaseHTTPRequestHandler)
    actual_port = listener.server_address[1]
    redirect_uri = f"http://{host}:{actual_port}{CALLBACK_PATH}"
    result: dict[str, object] = {}
    done = threading.Event()
    started = False

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            from urllib.parse import parse_qs, urlparse

            parts = urlparse(self.path)
            if parts.path != CALLBACK_PATH:
                self.send_error(404)
                return
            try:
                flow.callback(
                    {key: values[0] for key, values in parse_qs(parts.query).items()}
                )
            except ValueError as exc:
                result["error"] = exc
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"authorization failed\n")
            else:
                result["ok"] = True
                self.send_response(200)
                self.end_headers()
                self.wfile.write(
                    b"<!doctype html><title>Easley</title>"
                    b"<p>Authorization complete. You can return to the"
                    b" terminal.</p>\n"
                )
            done.set()

        def log_message(self, *args) -> None:  # noqa: ANN002
            return

    listener.RequestHandlerClass = Handler
    thread: threading.Thread | None = None
    try:
        auth_url = flow.prepare(redirect_uri)
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        started = True
        if output is not None:
            output.write(
                "Open this URL to authorize easley-cli:\n\n"
                f"{auth_url}\n\nWaiting for the loopback callback on"
                f" {redirect_uri}\n"
            )
            output.flush()
        if ready is not None:
            ready(redirect_uri)
        if not done.wait(timeout):
            raise TimeoutError("login timed out waiting for the browser callback")
        if "error" in result:
            raise result["error"]  # type: ignore[misc]
        return flow.exchange()
    finally:
        if started:
            listener.shutdown()
        listener.server_close()
        if thread is not None:
            thread.join(timeout=1.0)


def _expires_at(seconds: Any, now: Callable[[], datetime]) -> datetime:
    try:
        value = int(seconds)
    except (TypeError, ValueError):
        return datetime(1, 1, 1, tzinfo=UTC)
    if value <= 0:
        return datetime(1, 1, 1, tzinfo=UTC)
    return now() + timedelta(seconds=value)


def _request_token(
    transport: Transport | None,
    endpoint: str,
    form: dict[str, Any],
    now: Callable[[], datetime],
) -> dict:
    body = urlencode(sorted(_stringify(form).items())).encode("utf-8")
    try:
        response = _client(transport)(
            "POST",
            endpoint,
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": "easley-cli/1",
            },
            body,
            30.0,
        )
    except TransportError as exc:
        raise ValueError("token endpoint request failed") from exc
    try:
        value = json.loads(response.body[:MAX_METADATA_BODY])
    except (UnicodeDecodeError, json.JSONDecodeError):
        value = {}
    if not isinstance(value, dict):
        value = {}
    if response.status != 200:
        raw_code = str(value.get("error") or "").strip()
        code = (
            raw_code
            if _OAUTH_CODE.fullmatch(raw_code)
            else (
                f"http_{response.status}"
                if not raw_code
                else "token_request_failed"
            )
        )
        message = "token request failed: " + code
        if code in {"invalid_grant", "invalid_client"}:
            raise api.LoginRequired("login required: " + message)
        raise ValueError(message)
    if not value.get("access_token"):
        raise ValueError("token response contained no access token")
    token_type = str(value.get("token_type") or "")
    if token_type and token_type.lower() != "bearer":
        raise ValueError("token response used an unsupported token type")
    return value


def _stringify(form: dict[str, Any]) -> dict[str, str]:
    return {key: str(value) for key, value in form.items()}


def refresh_tokens(
    current: Tokens,
    transport: Transport | None = None,
    now: Callable[[], datetime] = utcnow,
) -> Tokens:
    """Exchange a refresh token at the persisted issuer registration."""
    if not current.refresh_token:
        raise api.LoginRequired("login required")
    if not (
        current.client_id
        and current.issuer
        and current.token_endpoint
        and current.audience
    ):
        raise api.LoginRequired(
            "login required: the stored credential has no issuing registration;"
            " run easley-cli login in this context"
        )
    try:
        _validate_issuer_endpoint(
            current.token_endpoint, current.issuer, "token endpoint"
        )
    except ValueError as exc:
        raise api.LoginRequired(
            "login required: stored token endpoint is no longer valid;"
            " run easley-cli login"
        ) from exc
    token = _request_token(
        transport,
        current.token_endpoint,
        {
            "grant_type": "refresh_token",
            "refresh_token": current.refresh_token,
            "client_id": current.client_id,
            "resource": current.audience,
        },
        now,
    )
    scopes = effective_scopes(str(token.get("scope") or ""), current.scopes, True)
    refreshed = Tokens(
        server=current.server,
        audience=current.audience,
        client_id=current.client_id,
        issuer=current.issuer,
        token_endpoint=current.token_endpoint,
        resource_metadata=current.resource_metadata,
        authorization_server_metadata=current.authorization_server_metadata,
        scopes=scopes,
        access_token=str(token.get("access_token") or ""),
        refresh_token=str(token.get("refresh_token") or ""),
        token_type=current.token_type,
        scope=str(token.get("scope") or ""),
        expires_at=_expires_at(token.get("expires_in"), now),
    )
    if not refreshed.refresh_token:
        refreshed.refresh_token = current.refresh_token
    return refreshed
