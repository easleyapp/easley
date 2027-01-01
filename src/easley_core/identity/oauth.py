"""Transport-neutral OAuth authorization server.

The service owns dynamic client registration, discovery facts, authorization
requests, PKCE S256 verification, session-confirmed consent, opaque access and
refresh tokens, refresh rotation and family revocation. HTTP handlers map
:class:`OAuthError` to JSON error bodies and :class:`AuthorizationError` to a
redirect back to the client. Cookies, CSRF checks and page rendering stay in
the transport adapter.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Unpack

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from easley_core.audit import AuditFields, record_history
from easley_core.identity.credentials import (
    control_session,
    hash_secret,
    is_active,
    new_token,
    stamp,
    utcnow,
)
from easley_core.membership import is_removed
from easley_core.store.models import (
    OAuthApiAccessLink,
    OAuthApiHandoff,
    OAuthClient,
    OAuthCode,
    OAuthRequest,
    OAuthToken,
    User,
    Workspace,
)

from .oauth_metadata import (
    ClientMetadataResolver,
    ClientMetadataUnavailable,
    ClientMetadataUnsafe,
    metadata_client_url,
)
from .oauth_redirect import (
    MAX_REDIRECT_URIS,
    client_display,
    client_id_for_log,
    origin_only,
    parse_redirect_uri,
    redirect_uri_registered,
)

__all__ = [
    "ACCESS_TOKEN_TTL",
    "API_ACCESS_TTL",
    "API_HANDOFF_TTL",
    "CODE_TTL",
    "MAX_OUTSTANDING_API_HANDOFFS",
    "REQUEST_TTL",
    "APITokenSet",
    "AuthorizationError",
    "AuthorizationRequest",
    "AuthorizationResume",
    "AuthorizationStart",
    "ConsentFlowError",
    "ConsentResult",
    "OAuthError",
    "OAuthService",
    "TokenSet",
    "UnknownClientError",
    "authorization_continuation",
    "client_display",
    "client_id_for_log",
    "normalize_api_scope",
    "normalize_mcp_scope",
    "origin_only",
    "pkce_s256",
    "scope_subset",
]

SCOPE_MCP = "mcp"
SCOPE_OFFLINE = "offline_access"
SCOPE_APPS_READ = "apps:read"
SCOPE_APPS_MANAGE = "apps:manage"
SCOPE_APPS_USE = "apps:use"

REQUEST_TTL = timedelta(minutes=10)
CODE_TTL = timedelta(seconds=60)
ACCESS_TOKEN_TTL = timedelta(hours=1)
REFRESH_TOKEN_TTL = timedelta(days=30)
API_HANDOFF_TTL = timedelta(seconds=60)
API_ACCESS_TTL = timedelta(minutes=15)
MAX_OUTSTANDING_API_HANDOFFS = 8

_UNKNOWN_CLIENT = "unknown client or redirect URI"


class OAuthError(Exception):
    """An OAuth protocol error rendered as a JSON error body."""

    def __init__(self, code: str, description: str, *, status: int = 400) -> None:
        super().__init__(description)
        self.code = code
        self.description = description
        self.status = status

    def as_response(self) -> dict[str, str]:
        return {"error": self.code, "error_description": self.description}


class UnknownClientError(OAuthError):
    """The client or its redirect URI is not registered."""

    def __init__(self, description: str = _UNKNOWN_CLIENT) -> None:
        super().__init__("invalid_client", description)


class AuthorizationError(OAuthError):
    """An authorization request error redirected to the client callback."""

    def __init__(
        self,
        code: str,
        description: str,
        *,
        redirect_uri: str,
        state: str,
    ) -> None:
        super().__init__(code, description)
        self.redirect_uri = redirect_uri
        self.state = state


class ConsentFlowError(Exception):
    """A consent step that the transport renders as a connection page.

    ``kind`` is ``expired``, ``stale``, ``mismatch``, ``signed_out``,
    ``invalid`` or ``failure``.
    """

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


@dataclass(frozen=True)
class AuthorizationRequest:
    """Detached authorization request fields used after its transaction ends."""

    id: str
    client_id: str
    redirect_uri: str
    state: str
    code_challenge: str
    scope: str
    resource: str
    user_id: int | None
    expires_at: str
    created_at: str


@dataclass(frozen=True)
class AuthorizationStart:
    """A new authorization request and the cookie value that selects it."""

    request: AuthorizationRequest
    cookie_token: str
    signed_in: bool
    session: object | None


@dataclass(frozen=True)
class AuthorizationResume:
    """The outcome of resuming a pending request after sign-up or sign-in.

    ``outcome`` is ``consent``, ``sign_in``, ``expired``, ``stale``,
    ``mismatch`` or ``failure``.
    """

    outcome: str
    request: AuthorizationRequest | None = None
    session: object | None = None


@dataclass(frozen=True)
class ConsentResult:
    """The redirect a consent decision produces."""

    redirect_uri: str
    state: str
    iss: str
    code: str | None = None
    error: str | None = None
    error_description: str = ""
    sign_out_session_id: str | None = None


@dataclass(frozen=True)
class TokenSet:
    """Opaque tokens returned by the token endpoint."""

    access_token: str
    refresh_token: str
    scope: str
    expires_in: int
    token_type: str = "Bearer"

    def as_response(self) -> dict[str, object]:
        return {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "refresh_token": self.refresh_token,
            "scope": self.scope,
        }


@dataclass(frozen=True)
class APITokenSet:
    """One API-only access token exchanged from an MCP handoff code."""

    access_token: str
    scope: str
    expires_in: int
    token_type: str = "Bearer"

    def as_response(self) -> dict[str, object]:
        return {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "scope": self.scope,
        }


def pkce_s256(verifier: str, challenge: str) -> bool:
    """Verify an RFC 7636 S256 code challenge in constant time."""
    digest = hashlib.sha256(verifier.encode("utf-8")).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(encoded.encode("ascii"), challenge.encode("utf-8"))


def normalize_mcp_scope(raw: str) -> str | None:
    """Normalize MCP scopes, defaulting an empty request to ``mcp``."""
    raw = raw.strip()
    if not raw:
        return SCOPE_MCP
    seen: set[str] = set()
    ordered: list[str] = []
    for part in raw.split():
        if part not in (SCOPE_MCP, SCOPE_OFFLINE):
            return None
        if part not in seen:
            seen.add(part)
            ordered.append(part)
    return " ".join(ordered) if ordered else SCOPE_MCP


def normalize_api_scope(raw: str) -> str | None:
    """Normalize API scopes; require an explicit apps scope."""
    raw = raw.strip()
    if not raw:
        return None
    read = manage = use = offline = False
    for part in raw.split():
        if part == SCOPE_APPS_READ:
            read = True
        elif part == SCOPE_APPS_MANAGE:
            manage = True
        elif part == SCOPE_APPS_USE:
            use = True
        elif part == SCOPE_OFFLINE:
            offline = True
        else:
            return None
    if not (read or manage or use):
        return None
    ordered = [
        scope
        for scope, present in (
            (SCOPE_APPS_READ, read),
            (SCOPE_APPS_MANAGE, manage),
            (SCOPE_APPS_USE, use),
            (SCOPE_OFFLINE, offline),
        )
        if present
    ]
    return " ".join(ordered)


def scope_subset(subset: str, superset: str) -> bool:
    """Report whether every token in ``subset`` appears in ``superset``."""
    have = set(superset.split())
    return all(part in have for part in subset.split())


def same_scope_set(left: str, right: str) -> bool:
    """Report whether two scope strings contain the same tokens."""
    return scope_subset(left, right) and scope_subset(right, left)


def authorization_continuation(request: AuthorizationRequest) -> str:
    """Rebuild the authorize URL for a pending request during sign-in."""
    from urllib.parse import urlencode

    values = [
        ("response_type", "code"),
        ("client_id", request.client_id),
        ("redirect_uri", request.redirect_uri),
    ]
    if request.state:
        values.append(("state", request.state))
    values.extend(
        [
            ("code_challenge", request.code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", request.scope),
            ("resource", request.resource),
        ]
    )
    return "/oauth/authorize?" + urlencode(values)


@dataclass(frozen=True)
class _IssuedTokens:
    access_plain: str
    refresh_plain: str
    access: OAuthToken
    refresh: OAuthToken


class OAuthService:
    """Issue and rotate OAuth credentials against the core database."""

    def __init__(
        self,
        database,
        *,
        base_url: str,
        mcp_resource: str,
        api_resource: str,
        access_ttl: timedelta = ACCESS_TOKEN_TTL,
        refresh_ttl: timedelta = REFRESH_TOKEN_TTL,
        metadata: ClientMetadataResolver | None = None,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self._database = database
        self._base_url = base_url
        self._mcp_resource = mcp_resource
        self._api_resource = api_resource
        self._access_ttl = access_ttl
        self._refresh_ttl = refresh_ttl
        self._metadata = metadata
        self._now = now

    # Discovery

    def scopes_supported(self) -> list[str]:
        return [
            SCOPE_MCP,
            SCOPE_APPS_READ,
            SCOPE_APPS_MANAGE,
            SCOPE_APPS_USE,
            SCOPE_OFFLINE,
        ]

    def protected_resource_metadata(self) -> dict[str, object]:
        return {
            "resource": self._mcp_resource,
            "authorization_servers": [self._base_url],
            "scopes_supported": [SCOPE_MCP, SCOPE_OFFLINE],
            "bearer_methods_supported": ["header"],
        }

    def api_protected_resource_metadata(self) -> dict[str, object]:
        return {
            "resource": self._api_resource,
            "authorization_servers": [self._base_url],
            "scopes_supported": [
                SCOPE_APPS_READ,
                SCOPE_APPS_MANAGE,
                SCOPE_APPS_USE,
                SCOPE_OFFLINE,
            ],
            "bearer_methods_supported": ["header"],
        }

    def authorization_server_metadata(self) -> dict[str, object]:
        return {
            "issuer": self._base_url,
            "authorization_endpoint": self._base_url + "/oauth/authorize",
            "token_endpoint": self._base_url + "/oauth/token",
            "registration_endpoint": self._base_url + "/oauth/register",
            "scopes_supported": self.scopes_supported(),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "authorization_response_iss_parameter_supported": True,
            "client_id_metadata_document_supported": True,
        }

    def resource_supported(self, resource: str) -> bool:
        return resource in (self._mcp_resource, self._api_resource)

    def _resource_label(self, resource: str) -> str:
        if resource == self._api_resource:
            return "API"
        if resource == self._mcp_resource:
            return "MCP"
        return "unknown"

    def normalize_scope(self, resource: str, raw: str) -> str | None:
        """Apply the scope rules of the selected resource."""
        if resource == self._api_resource:
            return normalize_api_scope(raw)
        return normalize_mcp_scope(raw)

    # Clients

    def authorize_client(self, client_id: str, redirect_uri: str) -> None:
        """Refuse an unknown client or unregistered callback."""
        if metadata_client_url(client_id) is not None:
            self._authorize_metadata_client(client_id, redirect_uri)
            return
        with self._database.read() as session:
            client = session.get(OAuthClient, client_id)
            registered = json.loads(client.redirect_uris) if client is not None else []
        if client is None or not redirect_uri_registered(registered, redirect_uri):
            raise UnknownClientError()

    def _authorize_metadata_client(self, client_id: str, redirect_uri: str) -> None:
        if self._metadata is None:
            raise OAuthError(
                "server_error", "client metadata resolver is unavailable", status=500
            )
        try:
            metadata = self._metadata.resolve(client_id)
        except ClientMetadataUnsafe as error:
            raise UnknownClientError(f"{_UNKNOWN_CLIENT}: {error}") from error
        except ClientMetadataUnavailable as error:
            raise OAuthError(
                "server_error", "client metadata resolver is unavailable", status=500
            ) from error
        stream = json.dumps(list(metadata.redirect_uris), separators=(",", ":"))
        now = self._now()
        with self._database.write() as session:
            client = session.get(OAuthClient, client_id)
            if client is None:
                session.add(
                    OAuthClient(
                        id=client_id,
                        redirect_uris=stream,
                        created_at=stamp(now),
                    )
                )
            else:
                client.redirect_uris = stream
        if not redirect_uri_registered(metadata.redirect_uris, redirect_uri):
            raise UnknownClientError()

    def register_client(
        self, payload: Mapping[str, object]
    ) -> tuple[int, dict[str, object]]:
        """Validate a dynamic client registration and store the client."""
        redirect_uris = payload.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not all(
            isinstance(uri, str) for uri in redirect_uris
        ):
            raise OAuthError("invalid_client_metadata", "malformed JSON body")
        if not redirect_uris:
            raise OAuthError("invalid_redirect_uri", "redirect_uris is required")
        if len(redirect_uris) > MAX_REDIRECT_URIS:
            raise OAuthError("invalid_redirect_uri", "too many redirect_uris")
        for uri in redirect_uris:
            if parse_redirect_uri(uri) is None:
                raise OAuthError("invalid_redirect_uri", "redirect_uri is invalid")
        auth_method = payload.get("token_endpoint_auth_method")
        if auth_method is not None and not isinstance(auth_method, str):
            raise OAuthError("invalid_client_metadata", "malformed JSON body")
        if auth_method and auth_method != "none":
            raise OAuthError(
                "invalid_client_metadata", "token_endpoint_auth_method must be none"
            )
        grant_types = self._string_list(payload.get("grant_types"))
        if grant_types is None:
            raise OAuthError("invalid_client_metadata", "malformed JSON body")
        for grant_type in grant_types:
            if grant_type not in ("authorization_code", "refresh_token"):
                raise OAuthError("invalid_client_metadata", "unsupported grant type")
        response_types = self._string_list(payload.get("response_types"))
        if response_types is None:
            raise OAuthError("invalid_client_metadata", "malformed JSON body")
        for response_type in response_types:
            if response_type != "code":
                raise OAuthError("invalid_client_metadata", "unsupported response type")
        scope = payload.get("scope")
        if scope is not None and not isinstance(scope, str):
            raise OAuthError("invalid_client_metadata", "malformed JSON body")
        client_name = payload.get("client_name")
        if client_name is not None and not isinstance(client_name, str):
            raise OAuthError("invalid_client_metadata", "malformed JSON body")

        now = self._now()
        client_id = "easley-" + new_token()
        with self._database.write() as session:
            session.add(
                OAuthClient(
                    id=client_id,
                    redirect_uris=json.dumps(
                        list(redirect_uris), separators=(",", ":")
                    ),
                    created_at=stamp(now),
                )
            )
        response: dict[str, object] = {
            "client_id": client_id,
            "redirect_uris": list(redirect_uris),
            "token_endpoint_auth_method": "none",
            "grant_types": grant_types or ["authorization_code", "refresh_token"],
            "response_types": response_types or ["code"],
            "client_id_issued_at": int(now.timestamp()),
        }
        if scope:
            response["scope"] = scope
        return 201, response

    @staticmethod
    def _string_list(value: object) -> list[str] | None:
        if value is None:
            return []
        if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value
        ):
            return None
        return value

    # Authorization

    def begin_authorization(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        code_challenge_method: str,
        resource: str,
        scope: str,
        session_token: str | None = None,
    ) -> AuthorizationStart:
        """Validate an authorization request and persist it before consent."""
        self.authorize_client(client_id, redirect_uri)
        if code_challenge_method != "S256" or not code_challenge:
            raise AuthorizationError(
                "invalid_request",
                "PKCE S256 is required",
                redirect_uri=redirect_uri,
                state=state,
            )
        if not self.resource_supported(resource):
            raise AuthorizationError(
                "invalid_request",
                "resource is invalid",
                redirect_uri=redirect_uri,
                state=state,
            )
        normalized = self.normalize_scope(resource, scope)
        if normalized is None:
            raise AuthorizationError(
                "invalid_scope",
                "unsupported scope",
                redirect_uri=redirect_uri,
                state=state,
            )

        now = self._now()
        plain = new_token()
        request_id = hash_secret(plain)
        with self._database.write() as session:
            session_info = None
            if session_token:
                session_info = control_session(session, session_token, now)
            user_id = _session_user_id(session_info)
            request = OAuthRequest(
                id=request_id,
                client_id=client_id,
                redirect_uri=redirect_uri,
                state=state,
                code_challenge=code_challenge,
                scope=normalized,
                resource=resource,
                user_id=user_id,
                expires_at=stamp(now + REQUEST_TTL),
                created_at=stamp(now),
            )
            session.add(request)
            view = _request_view(request)
        return AuthorizationStart(
            request=view,
            cookie_token=plain,
            signed_in=session_info is not None,
            session=session_info,
        )

    def resume_authorization(
        self,
        *,
        request_id: str,
        cookie_token: str,
        session_token: str | None,
    ) -> AuthorizationResume:
        """Resume a pending request after sign-up or sign-in without new authority."""
        if not cookie_token or not request_id:
            return AuthorizationResume("expired")
        if not hmac.compare_digest(hash_secret(cookie_token), request_id):
            return AuthorizationResume("stale")
        with self._database.read() as session:
            row = session.get(OAuthRequest, request_id)
            view = _request_view(row) if row is not None else None
        if view is None:
            return AuthorizationResume("expired")
        now = self._now()
        if not is_active(view.expires_at, now):
            return AuthorizationResume("expired")
        try:
            self.authorize_client(view.client_id, view.redirect_uri)
        except OAuthError:
            return AuthorizationResume("failure")
        if (
            not self.resource_supported(view.resource)
            or self.normalize_scope(view.resource, view.scope) is None
        ):
            return AuthorizationResume("expired")
        info = None
        if session_token:
            with self._database.read() as session:
                info = control_session(session, session_token, now)
        if info is None:
            return AuthorizationResume("sign_in", request=view)
        user_id = _session_user_id(info)
        if view.user_id is not None and view.user_id != user_id:
            with self._database.write() as session:
                current = session.get(OAuthRequest, view.id)
                if current is not None:
                    session.delete(current)
            return AuthorizationResume("mismatch")
        if view.user_id is None:
            with self._database.write() as session:
                if is_removed(session, user_id):
                    return AuthorizationResume("sign_in", request=view)
                bound = session.execute(
                    update(OAuthRequest)
                    .where(
                        OAuthRequest.id == view.id,
                        (OAuthRequest.user_id.is_(None))
                        | (OAuthRequest.user_id == user_id),
                    )
                    .values(user_id=user_id)
                ).rowcount
                if bound != 1:
                    current = session.get(OAuthRequest, view.id)
                    if current is None or current.user_id != user_id:
                        return AuthorizationResume("stale")
        return AuthorizationResume("consent", request=view, session=info)

    def decide(
        self,
        *,
        cookie_token: str,
        request_id: str,
        decision: str,
        session_token: str,
    ) -> ConsentResult:
        """Apply a consent decision and issue a code only for a live session."""
        now = self._now()
        with self._database.read() as session:
            info = control_session(session, session_token, now)
        if info is None:
            raise ConsentFlowError("signed_out")
        if decision not in ("allow", "deny"):
            raise ConsentFlowError("invalid")
        user_id = _session_user_id(info)
        if not cookie_token:
            raise ConsentFlowError("expired")

        state = "ok"
        request_view: AuthorizationRequest | None = None
        with self._database.write() as session:
            row = session.get(OAuthRequest, hash_secret(cookie_token))
            if row is None:
                state = "expired"
            else:
                request_view = _request_view(row)
                if not is_active(row.expires_at, now):
                    session.delete(row)
                    request_view = None
                    state = "expired"
                elif request_id != row.id:
                    request_view = None
                    state = "stale"
                elif row.user_id is None or row.user_id != user_id:
                    session.delete(row)
                    request_view = None
                    state = "mismatch"
                else:
                    session.delete(row)
                    if decision == "deny":
                        live = control_session(session, session_token, now)
                        if live is not None and live.user.id == user_id:
                            self._record_access_event(
                                session, live.user.id, "oauth_consent_decided", now,
                                request_view.resource, request_view.client_id,
                                request_view.scope, source="dashboard", outcome="denied",
                                reason="consent_denied",
                            )
        # Deleting the request commits with the decision; a failed decision
        # below must not leave a request that could still be approved.
        if state != "ok" or request_view is None:
            raise ConsentFlowError(state)

        if decision == "deny":
            return ConsentResult(
                request_view.redirect_uri,
                request_view.state,
                self._base_url,
                error="access_denied",
                error_description="The user denied the request",
                sign_out_session_id=_session_id(info),
            )
        if not self.resource_supported(request_view.resource):
            return ConsentResult(
                request_view.redirect_uri,
                request_view.state,
                self._base_url,
                error="invalid_request",
                error_description="resource is not available",
            )

        code_plain = new_token()
        code = OAuthCode(
            code_hash=hash_secret(code_plain),
            client_id=request_view.client_id,
            redirect_uri=request_view.redirect_uri,
            user_id=user_id,
            resource=request_view.resource,
            scope=request_view.scope,
            code_challenge=request_view.code_challenge,
            consumed_at=None,
            expires_at=stamp(now + CODE_TTL),
        )
        expired = False
        with self._database.write() as session:
            live = control_session(session, session_token, now)
            if live is None or _session_user_id(live) != user_id:
                expired = True
            else:
                session.add(code)
                self._record_access_event(
                    session, user_id, "oauth_consent_decided", now,
                    code.resource, code.client_id, code.scope, source="dashboard",
                )
        if expired:
            raise ConsentFlowError("expired")
        return ConsentResult(
            request_view.redirect_uri,
            request_view.state,
            self._base_url,
            code=code_plain,
        )

    # Tokens

    def token(self, form: Mapping[str, str]) -> TokenSet:
        """Handle one token-endpoint form submission."""
        if any(
            field in form
            for field in ("client_assertion", "client_assertion_type", "client_secret")
        ):
            raise OAuthError("invalid_client", "client authentication is not supported")
        grant_type = form.get("grant_type", "")
        if grant_type == "authorization_code":
            return self._authorization_code(form)
        if grant_type == "refresh_token":
            return self._refresh_token(form)
        raise OAuthError("unsupported_grant_type", "unsupported grant_type")

    def _authorization_code(self, form: Mapping[str, str]) -> TokenSet:
        code_plain = form.get("code", "")
        client_id = form.get("client_id", "")
        redirect_uri = form.get("redirect_uri", "")
        verifier = form.get("code_verifier", "")
        resource = form.get("resource", "")
        if not code_plain or not client_id or not redirect_uri or not verifier:
            raise OAuthError("invalid_request", "missing required parameter")
        code_hash = hash_secret(code_plain)
        with self._database.read() as session:
            row = session.get(OAuthCode, code_hash)
            code = _code_snapshot(row)
        if code is None:
            raise OAuthError("invalid_grant", "unknown code")
        if code.client_id != client_id or code.redirect_uri != redirect_uri:
            raise OAuthError("invalid_grant", "code does not match client")
        if resource and resource != code.resource:
            raise OAuthError("invalid_grant", "resource mismatch")
        if not self.resource_supported(code.resource):
            raise OAuthError("invalid_grant", "resource is not available")
        if not pkce_s256(verifier, code.code_challenge):
            raise OAuthError("invalid_grant", "PKCE verification failed")

        now = self._now()
        issued = self._new_token_set(
            code.user_id, code.client_id, code.resource, code.scope, new_token(), now
        )
        with self._database.write() as session:
            row = session.get(OAuthCode, code_hash)
            consumed = False
            if (
                row is None
                or row.consumed_at is not None
                or not is_active(row.expires_at, now)
                or is_removed(session, row.user_id)
            ):
                consumed = True
            else:
                changed = session.execute(
                    update(OAuthCode)
                    .where(
                        OAuthCode.code_hash == code_hash,
                        OAuthCode.consumed_at.is_(None),
                    )
                    .values(consumed_at=stamp(now))
                ).rowcount
                if changed != 1:
                    consumed = True
                else:
                    session.add_all([issued.access, issued.refresh])
                    self._record_access_event(
                        session, code.user_id, "oauth_granted", now, code.resource,
                        code.client_id, code.scope, source="api", outcome="completed",
                    )
        if consumed:
            raise OAuthError("invalid_grant", "code is used or expired")
        return _token_set(issued, code.scope, self._access_ttl)

    def _refresh_token(self, form: Mapping[str, str]) -> TokenSet:
        refresh_plain = form.get("refresh_token", "")
        client_id = form.get("client_id", "")
        resource = form.get("resource", "")
        requested = form.get("scope", "").strip()
        if not refresh_plain or not client_id:
            raise OAuthError("invalid_request", "missing required parameter")
        old_hash = hash_secret(refresh_plain)
        with self._database.read() as session:
            row = session.scalar(
                select(OAuthToken).where(OAuthToken.token_hash == old_hash)
            )
            old = _token_snapshot(row)
        if old is None or old.kind != "refresh" or old.client_id != client_id:
            raise OAuthError("invalid_grant", "unknown refresh token")
        if resource and resource != old.resource:
            raise OAuthError("invalid_grant", "resource mismatch")
        if not self.resource_supported(old.resource):
            raise OAuthError("invalid_grant", "resource is not available")
        effective = old.scope
        if requested:
            normalized = self.normalize_scope(old.resource, requested)
            if normalized is None:
                raise OAuthError("invalid_scope", "scope is invalid for this resource")
            if not scope_subset(normalized, old.scope):
                raise OAuthError(
                    "invalid_scope", "scope expansion requires authorization"
                )
            if not same_scope_set(normalized, old.scope):
                effective = normalized

        now = self._now()
        issued = self._new_token_set(
            old.user_id, old.client_id, old.resource, effective, old.family_id, now
        )
        reused = False
        with self._database.write() as session:
            row = session.scalar(
                select(OAuthToken).where(OAuthToken.token_hash == old_hash)
            )
            if row is None or row.kind != "refresh":
                reused = True
            elif is_removed(session, row.user_id):
                reused = True
            elif row.revoked_at is not None:
                revoked = session.execute(
                    update(OAuthToken)
                    .where(
                        OAuthToken.family_id == row.family_id,
                        OAuthToken.revoked_at.is_(None),
                    )
                    .values(revoked_at=stamp(now))
                ).rowcount
                if revoked:
                    self._record_access_event(
                        session, row.user_id, "oauth_grant_revoked_on_reuse", now,
                        old.resource, row.client_id, row.scope, source="system",
                        actor_type="system", reason="refresh_reuse", outcome="completed",
                        subject_user_id=row.user_id,
                    )
                reused = True
            elif not is_active(row.expires_at, now):
                reused = True
            else:
                changed = session.execute(
                    update(OAuthToken)
                    .where(
                        OAuthToken.token_hash == old_hash,
                        OAuthToken.revoked_at.is_(None),
                    )
                    .values(revoked_at=stamp(now))
                ).rowcount
                if changed != 1:
                    reused = True
                else:
                    session.add_all([issued.access, issued.refresh])
                    audit: AuditFields = {"source": "api", "outcome": "completed"}
                    action = "oauth_token_refreshed"
                    if not same_scope_set(old.scope, effective):
                        action = "oauth_scope_changed"
                        audit.update(before={"scopes": old.scope}, after={"scopes": effective})
                    self._record_access_event(
                        session, row.user_id, action, now, row.resource, row.client_id, effective, **audit,
                    )
        if reused:
            raise OAuthError(
                "invalid_grant",
                "refresh token is invalid",
            )
        return _token_set(issued, effective, self._access_ttl)

    def issue_api_access(
        self,
        *,
        token_id: int,
        user_id: int,
        workspace_id: int,
        scopes: list[str],
    ) -> dict[str, object]:
        """Mint one short-lived, single-use API handoff from a live MCP grant."""
        if not _positive_int(token_id) or not _positive_int(user_id) or not _positive_int(
            workspace_id
        ):
            raise OAuthError("invalid_grant", "MCP access token is not live")
        normalized = _normalize_handoff_scopes(scopes)
        if normalized is None:
            raise OAuthError("invalid_scope", "scope is invalid for this resource")
        now = self._now()
        with self._database.write() as session:
            _cleanup_api_handoffs(session, now)
            parent = self._live_mcp_token(session, token_id, now)
            if parent is None or parent.user_id != user_id:
                raise OAuthError("invalid_grant", "MCP access token is not live")
            user = session.get(User, user_id)
            workspace = session.get(Workspace, workspace_id)
            if (
                user is None
                or user.workspace_id != workspace_id
                or is_removed(session, user_id)
                or workspace is None
                or workspace.plan != "free"
            ):
                raise OAuthError("invalid_grant", "MCP access token is not live")
            outstanding = sum(
                1
                for row in session.scalars(
                    select(OAuthApiHandoff).where(
                        OAuthApiHandoff.user_id == user_id,
                        OAuthApiHandoff.workspace_id == workspace_id,
                        OAuthApiHandoff.consumed_at.is_(None),
                    )
                )
                if is_active(row.expires_at, now)
            )
            if outstanding >= MAX_OUTSTANDING_API_HANDOFFS:
                raise OAuthError(
                    "invalid_request",
                    "Too many active API handoff codes",
                    status=429,
                )
            plain = new_token()
            expires_at, expires_in = _capped_lifetime(
                now, API_HANDOFF_TTL, parent.expires_at
            )
            session.add(
                OAuthApiHandoff(
                    code_hash=hash_secret(plain),
                    parent_token_id=parent.id,
                    user_id=user_id,
                    workspace_id=workspace_id,
                    scope=normalized,
                    consumed_at=None,
                    expires_at=expires_at,
                    created_at=stamp(now),
                )
            )
            self._record_access_event(
                session, user_id, "api_handoff_issued", now, self._api_resource,
                parent.client_id, normalized, source="mcp", outcome="completed",
            )
        return {
            "handoff_code": plain,
            "expires_in": expires_in,
            "scope": normalized,
        }

    def exchange_api_access(self, handoff_code: str) -> APITokenSet:
        """Consume one handoff code and issue a bounded API-only access token."""
        if not _valid_handoff_code(handoff_code):
            raise OAuthError("invalid_grant", "handoff code is invalid or expired")
        code_hash = hash_secret(handoff_code)
        now = self._now()
        with self._database.write() as session:
            _cleanup_api_handoffs(session, now)
            row = session.get(OAuthApiHandoff, code_hash)
            if (
                row is None
                or row.consumed_at is not None
                or not is_active(row.expires_at, now)
            ):
                raise OAuthError("invalid_grant", "handoff code is invalid or expired")
            parent = self._live_mcp_token(session, row.parent_token_id, now)
            if parent is None or parent.user_id != row.user_id:
                raise OAuthError("invalid_grant", "handoff code is invalid or expired")
            user = session.get(User, row.user_id)
            workspace = session.get(Workspace, row.workspace_id)
            if (
                user is None
                or user.workspace_id != row.workspace_id
                or is_removed(session, row.user_id)
                or workspace is None
                or workspace.plan != "free"
            ):
                raise OAuthError("invalid_grant", "handoff code is invalid or expired")
            normalized = _normalize_handoff_scopes(row.scope.split())
            if normalized is None or normalized != row.scope:
                raise OAuthError("invalid_grant", "handoff code is invalid or expired")
            changed = session.execute(
                update(OAuthApiHandoff)
                .where(
                    OAuthApiHandoff.code_hash == code_hash,
                    OAuthApiHandoff.consumed_at.is_(None),
                )
                .values(consumed_at=stamp(now))
            ).rowcount
            if changed != 1:
                raise OAuthError("invalid_grant", "handoff code is invalid or expired")
            access_plain = new_token()
            expires_at, expires_in = _capped_lifetime(
                now, API_ACCESS_TTL, parent.expires_at
            )
            token = OAuthToken(
                token_hash=hash_secret(access_plain),
                family_id=parent.family_id,
                kind="access",
                user_id=row.user_id,
                client_id=parent.client_id,
                resource=self._api_resource,
                scope=row.scope,
                expires_at=expires_at,
                revoked_at=None,
                created_at=stamp(now),
            )
            session.add(token)
            session.flush()
            session.add(
                OAuthApiAccessLink(
                    token_id=token.id,
                    parent_token_id=parent.id,
                    workspace_id=row.workspace_id,
                    created_at=stamp(now),
                )
            )
            self._record_access_event(
                session, row.user_id, "api_handoff_exchanged", now, self._api_resource,
                parent.client_id, row.scope, source="api", outcome="completed",
            )
        return APITokenSet(
            access_token=access_plain,
            scope=row.scope,
            expires_in=expires_in,
        )

    def _record_access_event(
        self, session: Session, user_id: int, action: str, now: datetime,
        resource: str, client_id: str, scopes: str, **fields: Unpack[AuditFields],
    ) -> None:
        workspace_id = session.scalar(select(User.workspace_id).where(User.id == user_id))
        if workspace_id is not None:
            client = client_id_for_log(client_id)
            if len(client) > 253 or not client.isprintable():
                client = "registered client"
            label = self._resource_label(resource)
            normalized = self.normalize_scope(resource, scopes) or ""
            record_history(
                session, workspace_id, user_id, action, now,
                detail=f"Client: {client}; resource: {label}; scopes: {normalized}",
                client=client, resource=label.lower(), scopes=normalized, **fields,
            )

    def _live_mcp_token(self, session, token_id: int, now: datetime) -> OAuthToken | None:
        if not _positive_int(token_id):
            return None
        token = session.get(OAuthToken, token_id)
        if (
            token is None
            or token.kind != "access"
            or token.revoked_at is not None
            or token.resource != self._mcp_resource
            or SCOPE_MCP not in token.scope.split()
            or not is_active(token.expires_at, now)
            or is_removed(session, token.user_id)
        ):
            return None
        return token

    def authenticate_access(
        self,
        token: str,
        *,
        resource: str | None = None,
        now: datetime | None = None,
    ) -> OAuthToken | None:
        """Return a live access token, or None for any inactive credential."""
        if not token:
            return None
        now = now or self._now()
        with self._database.read() as session:
            row = session.scalar(
                select(OAuthToken).where(OAuthToken.token_hash == hash_secret(token))
            )
            if row is None or row.kind != "access" or row.revoked_at is not None:
                return None
            if is_removed(session, row.user_id):
                return None
            if resource is not None and row.resource != resource:
                return None
            if not is_active(row.expires_at, now):
                return None
            link = session.get(OAuthApiAccessLink, row.id)
            if link is not None:
                user = session.get(User, row.user_id)
                workspace = session.get(Workspace, link.workspace_id)
                parent = self._live_mcp_token(session, link.parent_token_id, now)
                if (
                    user is None
                    or user.workspace_id != link.workspace_id
                    or is_removed(session, row.user_id)
                    or workspace is None
                    or workspace.plan != "free"
                    or parent is None
                    or parent.user_id != row.user_id
                ):
                    return None
            return row

    def _new_token_set(
        self,
        user_id: int,
        client_id: str,
        resource: str,
        scope: str,
        family_id: str,
        now: datetime,
    ) -> _IssuedTokens:
        access_plain = new_token()
        refresh_plain = new_token()
        return _IssuedTokens(
            access_plain=access_plain,
            refresh_plain=refresh_plain,
            access=OAuthToken(
                token_hash=hash_secret(access_plain),
                family_id=family_id,
                kind="access",
                user_id=user_id,
                client_id=client_id,
                resource=resource,
                scope=scope,
                expires_at=stamp(now + self._access_ttl),
                revoked_at=None,
                created_at=stamp(now),
            ),
            refresh=OAuthToken(
                token_hash=hash_secret(refresh_plain),
                family_id=family_id,
                kind="refresh",
                user_id=user_id,
                client_id=client_id,
                resource=resource,
                scope=scope,
                expires_at=stamp(now + self._refresh_ttl),
                revoked_at=None,
                created_at=stamp(now),
            ),
        )


def _positive_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _valid_handoff_code(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _normalize_handoff_scopes(scopes: object) -> str | None:
    if scopes is None:
        scopes = []
    if not isinstance(scopes, (list, tuple)) or not all(
        isinstance(item, str) for item in scopes
    ):
        return None
    parts = [part for item in scopes for part in item.split()]
    if not parts:
        parts = [SCOPE_APPS_READ]
    normalized = normalize_api_scope(" ".join(parts))
    if normalized is None or SCOPE_OFFLINE in normalized.split():
        return None
    return normalized


def _capped_lifetime(
    now: datetime, ttl: timedelta, parent_expires_at: str
) -> tuple[str, int]:
    candidate = now + ttl
    if is_active(parent_expires_at, candidate):
        return stamp(candidate), int(ttl.total_seconds())
    try:
        parent_expires = datetime.fromisoformat(parent_expires_at)
        if parent_expires.tzinfo is None or parent_expires.utcoffset() is None:
            raise ValueError("timestamp has no offset")
        remaining = (
            parent_expires.astimezone(UTC) - now
        ).total_seconds()
    except (TypeError, ValueError, OverflowError):
        return stamp(now), 0
    if remaining <= 0:
        return parent_expires_at, 1
    return parent_expires_at, max(1, int(remaining))


def _delete_chunks(session, statement, column, values: list) -> None:
    for start in range(0, len(values), 200):
        chunk = values[start : start + 200]
        if chunk:
            session.execute(statement.where(column.in_(chunk)))


def _cleanup_api_handoffs(session, now: datetime) -> None:
    expired = [
        code_hash
        for code_hash, expires_at in session.execute(
            select(OAuthApiHandoff.code_hash, OAuthApiHandoff.expires_at)
        )
        if not is_active(expires_at, now)
    ]
    _delete_chunks(
        session, delete(OAuthApiHandoff), OAuthApiHandoff.code_hash, expired
    )


def _token_set(issued: _IssuedTokens, scope: str, access_ttl: timedelta) -> TokenSet:
    return TokenSet(
        access_token=issued.access_plain,
        refresh_token=issued.refresh_plain,
        scope=scope,
        expires_in=int(access_ttl.total_seconds()),
    )


@dataclass(frozen=True)
class _CodeSnapshot:
    client_id: str
    redirect_uri: str
    user_id: int
    resource: str
    scope: str
    code_challenge: str


def _code_snapshot(row: OAuthCode | None) -> _CodeSnapshot | None:
    if row is None:
        return None
    return _CodeSnapshot(
        client_id=row.client_id,
        redirect_uri=row.redirect_uri,
        user_id=row.user_id,
        resource=row.resource,
        scope=row.scope,
        code_challenge=row.code_challenge,
    )


@dataclass(frozen=True)
class _TokenSnapshot:
    token_hash: str
    family_id: str
    kind: str
    user_id: int
    client_id: str
    resource: str
    scope: str
    expires_at: str
    revoked_at: str | None


def _token_snapshot(row: OAuthToken | None) -> _TokenSnapshot | None:
    if row is None:
        return None
    return _TokenSnapshot(
        token_hash=row.token_hash,
        family_id=row.family_id,
        kind=row.kind,
        user_id=row.user_id,
        client_id=row.client_id,
        resource=row.resource,
        scope=row.scope,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
    )


def _request_view(row: OAuthRequest) -> AuthorizationRequest:
    return AuthorizationRequest(
        id=row.id,
        client_id=row.client_id,
        redirect_uri=row.redirect_uri,
        state=row.state,
        code_challenge=row.code_challenge,
        scope=row.scope,
        resource=row.resource,
        user_id=row.user_id,
        expires_at=row.expires_at,
        created_at=row.created_at,
    )


def _session_user_id(info: object | None) -> int | None:
    if info is None:
        return None
    user = getattr(info, "user", None)
    if user is None:
        return None
    return int(user.id)


def _session_id(info: object | None) -> str | None:
    if info is None:
        return None
    session = getattr(info, "session", None)
    if session is None:
        return None
    return session.id
