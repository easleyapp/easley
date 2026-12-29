"""Send one bounded app-relative request for REST and MCP app inspection.

Inspection requires explicit app-use authority and the gateway's serving
check. Requests use the release's fixed loopback endpoint without environment
proxies, credentials or unsafe headers. The client limits both body sizes and
returns redirects without following them.

Callers pass an injected ``httpx.BaseTransport`` in tests. ``public_url`` is the
app's immutable native URL from the app view; it confines a loopback redirect
back to the public app origin. Without it, a redirect to the private endpoint is
removed instead of leaking the loopback address.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from urllib.parse import unquote_to_bytes, urlsplit, urlunsplit

import httpx
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from ..activity import ActivitySink, is_static_asset_request, request_event
from ..gateway import (
    APP_UNAVAILABLE,
    MIN_PROXY_PORT,
    PLATFORM_CACHE_CONTROL,
    serving_decision,
)
from ..identity.credentials import stamp, utcnow
from ..membership import is_removed
from ..store import models
from ..store.database import Database
from . import catalog

__all__ = [
    "HEADER_NAME",
    "MAX_HEADER_VALUE",
    "MAX_REQUEST_BYTES",
    "MAX_REQUEST_HEADERS",
    "MAX_REQUEST_HEADER_BYTES",
    "MAX_RESPONSE_BYTES",
    "MAX_SAFE_HEADERS",
    "TIMEOUT",
    "TTL",
    "Access",
    "AppAccessError",
    "BodyEncodingInvalid",
    "BodyTooLarge",
    "Evidence",
    "HeadersInvalid",
    "InvalidMethod",
    "InvalidPath",
    "RequestBodyTooLarge",
    "Request",
    "Response",
    "UseView",
    "allowed_request_header",
    "allowed_response_header",
    "check_use",
    "decode_body",
    "encode_body",
    "get_for_use",
    "is_textual",
    "normalize_method",
    "path_anomalous",
    "request_app",
    "safe_request_headers",
    "safe_response_headers",
    "validate_path",
]

HEADER_NAME = "X-Easley-App-Key"
"""Request header carrying a selected-app access key."""

TTL = timedelta(minutes=15)
"""Fixed lifetime of an issued app key; an existing key never slides."""

MAX_REQUEST_BYTES = 1 << 20
"""Largest decoded app request body."""

MAX_RESPONSE_BYTES = 256 << 10
"""Largest app response body retained before truncation."""

TIMEOUT = timedelta(seconds=10)
"""Overall deadline for one app request."""

MAX_SAFE_HEADERS = 48
MAX_HEADER_VALUE = 8 << 10
MAX_REQUEST_HEADERS = 32
MAX_REQUEST_HEADER_BYTES = 8 << 10

_PLATFORM_HEADERS = {
    "cache-control": PLATFORM_CACHE_CONTROL,
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}
_NOTE = (
    "The active release is recorded; the stable runtime endpoint is not "
    "pinned for this request."
)
_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
)
_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "cache-control",
        "content-type",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "if-range",
        "if-unmodified-since",
        "pragma",
        "prefer",
        "range",
        "x-requested-with",
    }
)
_RESPONSE_HEADERS = frozenset(
    {
        "allow",
        "cache-control",
        "content-disposition",
        "content-range",
        "content-security-policy",
        "content-type",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "etag",
        "last-modified",
        "location",
        "referrer-policy",
        "service-worker-allowed",
        "vary",
        "www-authenticate",
        "x-content-type-options",
    }
)
_HEADER_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", re.ASCII)


class AppAccessError(ValueError):
    """Base class for an app-relative request that cannot be sent."""


class InvalidMethod(AppAccessError):
    """The request method is not one of the seven app methods."""


class InvalidPath(AppAccessError):
    """The path is not a safe app-relative path."""


class BodyTooLarge(AppAccessError):
    """The decoded request body exceeds the request bound."""


class BodyEncodingInvalid(AppAccessError):
    """The body encoding is unsupported or its payload is malformed."""


class HeadersInvalid(AppAccessError):
    """Request headers are malformed, duplicated or over a bound."""


class RequestBodyTooLarge(catalog.CatalogError):
    """The decoded app request body exceeds the fixed limit."""

    code = "limit_exceeded"


@dataclass(frozen=True, slots=True)
class Access:
    """One issued app-scoped key and its public connection details."""

    app: str
    url: str
    header_name: str
    key: str
    expires_at: datetime

    def to_dict(self) -> dict[str, object]:
        """Return the JSON object for an issued key."""
        return {
            "app": self.app,
            "url": self.url,
            "header_name": self.header_name,
            "key": self.key,
            "expires_at": stamp(self.expires_at),
        }


@dataclass(frozen=True, slots=True)
class Request:
    """One bounded, app-relative request supplied by REST or MCP."""

    method: str = ""
    path: str = "/"
    headers: Mapping[str, str] | None = None
    body: str = ""
    encoding: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return the JSON object for an app request."""
        out: dict[str, object] = {"path": self.path}
        if self.method:
            out["method"] = self.method
        if self.headers:
            out["headers"] = dict(self.headers)
        if self.body:
            out["body"] = self.body
        if self.encoding:
            out["encoding"] = self.encoding
        return out


@dataclass(frozen=True, slots=True)
class Evidence:
    """Release context observed before and after one app request."""

    app: str
    source_version: int
    active_version_before: int = 0
    active_version_after: int = 0
    status_before: str = ""
    status_after: str = ""
    runtime_outcome_before: str = ""
    runtime_outcome_after: str = ""
    read_failed: bool = False
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return the JSON object for request evidence."""
        out: dict[str, object] = {
            "app": self.app,
            "source_version": self.source_version,
        }
        _put_optional(out, "active_version_before", self.active_version_before)
        _put_optional(out, "active_version_after", self.active_version_after)
        _put_optional(out, "status_before", self.status_before)
        _put_optional(out, "status_after", self.status_after)
        _put_optional(
            out, "runtime_outcome_before", self.runtime_outcome_before
        )
        _put_optional(
            out, "runtime_outcome_after", self.runtime_outcome_after
        )
        if self.read_failed:
            out["read_failed"] = True
        _put_optional(out, "note", self.note)
        return out


@dataclass(frozen=True, slots=True)
class Response:
    """One bounded, sanitized app response with release evidence."""

    status: int
    encoding: str
    duration_ms: int
    checked_at: datetime
    evidence: Evidence
    headers: Mapping[str, str] | None = None
    body: str = ""
    truncated: bool = False
    timed_out: bool = False

    def to_dict(self) -> dict[str, object]:
        """Return the JSON object for an app response."""
        out: dict[str, object] = {
            "status": self.status,
            "encoding": self.encoding,
            "duration_ms": self.duration_ms,
            "checked_at": stamp(self.checked_at),
            "evidence": self.evidence.to_dict(),
        }
        if self.headers:
            out["headers"] = dict(self.headers)
        if self.body:
            out["body"] = self.body
        if self.truncated:
            out["truncated"] = True
        if self.timed_out:
            out["timed_out"] = True
        return out


@dataclass(frozen=True, slots=True)
class UseView:
    """The safe app facts an app-use request may observe."""

    id: str
    name: str
    origin: str
    workspace_id: int
    public: bool
    source_version: int
    active_version: int
    status: str
    availability: str


@dataclass(frozen=True, slots=True)
class _AppRow:
    """The stored app columns the serving decision and evidence read."""

    id: str
    name: str
    origin: str
    workspace_id: int
    creator_id: int
    public: bool
    current_version: int
    digest: str
    desired: str
    state: str
    active_version: int
    active_digest: str
    port: int
    runtime_outcome: str
    deleted_at: str | None


@dataclass(slots=True)
class _Result:
    status: int
    headers: dict[str, list[str]]
    body: bytes
    truncated: bool = False
    timed_out: bool = False


def normalize_method(method: str) -> str:
    """Default an empty method to GET and reject unsupported methods."""
    if not isinstance(method, str):
        raise InvalidMethod("Unsupported request method")
    normalized = method.strip().upper()
    if not normalized:
        return "GET"
    if normalized not in _METHODS:
        raise InvalidMethod("Unsupported request method")
    return normalized


def validate_path(raw: str) -> str:
    """Accept one app-relative path with an optional query.

    Absolute URLs, fragments, backslashes, control characters, traversal
    segments and percent-encoding are rejected so a request cannot escape its
    app or be double-decoded.
    """
    if not isinstance(raw, str):
        raise InvalidPath("Invalid request path")
    if not raw:
        raw = "/"
    if not raw.startswith("/") or raw.startswith("//"):
        raise InvalidPath("Invalid request path")
    if "://" in raw:
        raise InvalidPath("Invalid request path")
    if "\\" in raw or "#" in raw:
        raise InvalidPath("Invalid request path")
    for character in raw:
        if ord(character) <= 0x20 or ord(character) == 0x7F:
            raise InvalidPath("Invalid request path")
    path_part = raw.split("?", 1)[0]
    if "%" in path_part:
        raise InvalidPath("Invalid request path")
    trimmed = path_part.removeprefix("/")
    if trimmed:
        # A canonical trailing slash marks a directory; interior empty
        # segments are not allowed.
        if trimmed.endswith("/"):
            trimmed = trimmed[:-1]
        for segment in trimmed.split("/"):
            if segment in ("", ".", ".."):
                raise InvalidPath("Invalid request path")
    return raw


def path_anomalous(decoded: str, escaped: str) -> bool:
    """Report whether a decoded path and its escaped form hide an encoding.

    Percent-encoding is accepted only for well-formed non-ASCII UTF-8 that
    decodes to the exact requested path.
    """
    if not isinstance(decoded, str) or not isinstance(escaped, str):
        return True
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
        if ord(character) < 0x20 or ord(character) == 0x7F:
            return True
        if character == "\\":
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


def allowed_request_header(name: str) -> bool:
    """Report whether an app request may send the named header."""
    return isinstance(name, str) and name.strip().lower() in _REQUEST_HEADERS


def allowed_response_header(name: str) -> bool:
    """Report whether an app response header may be surfaced."""
    return isinstance(name, str) and name.strip().lower() in _RESPONSE_HEADERS


def safe_request_headers(
    headers: Mapping[str, str] | None,
) -> dict[str, str]:
    """Validate an app request header map and project it onto the allowlist.

    Malformed names, CR/LF injection, case-insensitive duplicates and count or
    size overruns are rejected. Credentials, cookies, Host and forwarding
    headers are not on the allowlist and are dropped.
    """
    if not headers:
        return {}
    if not isinstance(headers, Mapping):
        raise HeadersInvalid("Invalid request headers")
    if len(headers) > MAX_REQUEST_HEADERS:
        raise HeadersInvalid("Invalid request headers")
    out: dict[str, str] = {}
    seen: set[str] = set()
    total = 0
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise HeadersInvalid("Invalid request headers")
        if _HEADER_NAME.fullmatch(name) is None or "\r" in value or "\n" in value:
            raise HeadersInvalid("Invalid request headers")
        lower = name.strip().lower()
        if lower in seen:
            raise HeadersInvalid("Invalid request headers")
        seen.add(lower)
        size = len(value.encode("utf-8"))
        if size > MAX_HEADER_VALUE:
            raise HeadersInvalid("Invalid request headers")
        total += size
        if total > MAX_REQUEST_HEADER_BYTES:
            raise HeadersInvalid("Invalid request headers")
        if lower not in _REQUEST_HEADERS:
            continue
        out[_canonical_header(name)] = value
    return out


def safe_response_headers(
    headers: (
        httpx.Headers
        | Mapping[str, str | Sequence[str]]
        | Iterable[tuple[str, str]]
    ),
) -> dict[str, str]:
    """Project response headers onto the allowlist with bounded values.

    Cookies and hosting-identifying headers are excluded by the allowlist.
    """
    out: dict[str, str] = {}
    for name, values in _group_headers(headers).items():
        if not allowed_response_header(name):
            continue
        value = ", ".join(values)
        encoded = value.encode("utf-8")
        if len(encoded) > MAX_HEADER_VALUE:
            value = encoded[:MAX_HEADER_VALUE].decode("utf-8", "ignore")
        out[name.strip().lower()] = value
        if len(out) >= MAX_SAFE_HEADERS:
            break
    return out


def decode_body(request: Request) -> bytes:
    """Return the decoded request body under the fixed request bound."""
    if request.encoding is None:
        encoding = ""
    elif isinstance(request.encoding, str):
        encoding = request.encoding.strip().lower()
    else:
        raise BodyEncodingInvalid("Invalid request body")
    if not isinstance(request.body, str):
        raise BodyEncodingInvalid("Invalid request body")
    body = request.body
    if encoding in ("", "utf8", "utf-8", "text"):
        try:
            data = body.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise BodyEncodingInvalid("Invalid request body") from exc
        if len(data) > MAX_REQUEST_BYTES:
            raise BodyTooLarge("Request body too large")
        return data
    if encoding == "base64":
        encoded = body.strip()
        if len(encoded) > _encoded_length(MAX_REQUEST_BYTES):
            raise BodyTooLarge("Request body too large")
        compact = encoded.replace("\r", "").replace("\n", "")
        try:
            data = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise BodyEncodingInvalid("Invalid request body") from exc
        if len(data) > MAX_REQUEST_BYTES:
            raise BodyTooLarge("Request body too large")
        return data
    raise BodyEncodingInvalid("Invalid request body")


def encode_body(body: bytes, content_type: str | None) -> tuple[str, str]:
    """Choose a truthful text or base64 representation for a response body."""
    if is_textual(content_type):
        try:
            return body.decode("utf-8"), "utf8"
        except UnicodeDecodeError:
            pass
    return base64.b64encode(body).decode("ascii"), "base64"


def is_textual(content_type: str | None) -> bool:
    """Report whether a content type is safe to return as text."""
    if not isinstance(content_type, str):
        return False
    content_type = content_type.strip().lower()
    if ";" in content_type:
        content_type = content_type.split(";", 1)[0].strip()
    if content_type.startswith("text/"):
        return True
    return content_type in {
        "application/json",
        "application/javascript",
        "application/xml",
        "application/x-www-form-urlencoded",
        "application/graphql",
        "application/ld+json",
        "application/problem+json",
        "image/svg+xml",
    }


def get_for_use(
    db: Database, actor: catalog.Actor, app_id: str
) -> UseView:
    """Return the safe app facts an app-use request may observe.

    Explicit use authority and exact workspace membership are required even
    for a public app. Read and management authority do not imply use.
    """
    row = _authorized_for_use(db, actor, app_id)
    decision = serving_decision(row)
    status = _status(row)
    return UseView(
        id=row.id,
        name=row.name,
        origin=row.origin,
        workspace_id=row.workspace_id,
        public=row.public,
        source_version=row.current_version,
        active_version=row.active_version,
        status=status,
        availability="pending" if status == "empty" else decision.outcome,
    )


def check_use(db: Database, actor: catalog.Actor, app_id: str) -> None:
    """Require use authority for one live app unless it is public.

    This is the separate use gate for app inspection. The inspection path calls
    ``get_for_use`` first, so a public app still needs explicit use authority
    and current workspace membership.
    """
    with db.read() as session:
        row = _load(session, app_id)
        if _deleting(row):
            raise catalog.AppNotFound("That app was not found.")
        if row.public:
            if actor.user_id == 0 or actor.workspace_id == 0:
                raise catalog.NotCreator("You do not have access to this app.")
            catalog.check_user_workspace(
                session, actor.user_id, actor.workspace_id
            )
            return
        if (
            not actor.can_use
            or actor.user_id == 0
            or actor.workspace_id != row.workspace_id
        ):
            raise catalog.NotCreator("You do not have access to this app.")
        catalog.check_user_workspace(
            session, actor.user_id, row.workspace_id
        )


def request_app(
    db: Database,
    actor: catalog.Actor,
    app_id: str,
    request: Request,
    *,
    transport: httpx.BaseTransport | None = None,
    public_url: str = "",
    now: Callable[[], datetime] | None = None,
    activity: ActivitySink | None = None,
    activity_auth: str = "",
) -> Response:
    """Send one bounded app-relative request and record release evidence.

    ``actor`` must carry explicit use authority. The request goes to the fixed
    loopback endpoint of the release the gateway's serving decision reports as
    running. Redirects are returned, not followed, and no environment proxy is
    consulted. Writes are sent once and never retried.

    ``public_url`` is used only to rewrite a redirect that points at the private
    loopback endpoint back to the app's public origin. When it is empty such a
    Location is removed rather than exposed.
    """
    clock = now or utcnow
    view = get_for_use(db, actor, app_id)
    check_use(db, actor, app_id)
    try:
        method = normalize_method(request.method)
    except InvalidMethod as exc:
        raise catalog.InvalidRequest("Unsupported request method.") from exc
    try:
        path = validate_path(request.path)
    except InvalidPath as exc:
        raise catalog.InvalidRequest(
            "The request path must be app-relative and free of traversal "
            "or encoding."
        ) from exc
    try:
        body = decode_body(request)
    except BodyTooLarge as exc:
        raise RequestBodyTooLarge(
            "The request body exceeds the 1 MiB decoded limit."
        ) from exc
    except BodyEncodingInvalid as exc:
        raise catalog.InvalidRequest(
            "The request body is invalid or too large."
        ) from exc
    try:
        headers = safe_request_headers(request.headers)
    except HeadersInvalid as exc:
        raise catalog.InvalidRequest(
            "The request headers are invalid."
        ) from exc

    app = _load_row(db, app_id)
    started = time.monotonic()
    decision = serving_decision(app)
    if decision.gone:
        result = _not_found_result(method)
    elif not decision.available:
        result = _unavailable_result(method)
    elif not MIN_PROXY_PORT <= decision.port <= 65535:
        result = _unavailable_result(method)
    else:
        result = _run_inspection(
            decision.port,
            method,
            path,
            headers,
            body,
            transport=transport,
            public_url=public_url,
        )

    evidence = Evidence(
        app=app.id,
        source_version=view.source_version,
        active_version_before=view.active_version,
        status_before=view.status,
        note=_NOTE,
    )
    after = _read_after(db, actor, app_id)
    if after is None:
        evidence = replace(evidence, read_failed=True)
    else:
        evidence = replace(
            evidence,
            active_version_after=after.active_version,
            status_after=after.status,
        )

    encoded, encoding = encode_body(
        result.body, _first_header(result.headers, "content-type")
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    checked_at = clock()
    if activity is not None and not is_static_asset_request(method, path):
        _record_inspection(db, activity, activity_auth, actor, app, method, path, result, duration_ms, checked_at)
    return Response(
        status=result.status,
        headers=safe_response_headers(result.headers),
        body=encoded,
        encoding=encoding,
        truncated=result.truncated,
        timed_out=result.timed_out,
        duration_ms=duration_ms,
        checked_at=checked_at,
        evidence=evidence,
    )


def _record_inspection(
    db: Database, activity: ActivitySink, auth: str, actor: catalog.Actor,
    app: models.App, method: str, path: str, result: _Result, duration_ms: int, checked_at: datetime,
) -> None:
    try:
        with db.read() as session:
            user = session.get(models.User, actor.user_id)
            if (
                user is None
                or is_removed(session, user.id)
                or user.workspace_id != app.workspace_id
            ):
                return
    except SQLAlchemyError:
        return
    activity.record(request_event(
        created_at=checked_at, workspace_id=app.workspace_id, app_id=app.id, name=app.name,
        actor_user_id=user.id, actor_email=user.email, auth=auth, method=method, path=path,
        status=result.status, duration_ms=duration_ms, bytes=len(result.body),
    ))


def _run_inspection(
    port: int,
    method: str,
    path: str,
    headers: Mapping[str, str],
    body: bytes,
    *,
    transport: httpx.BaseTransport | None,
    public_url: str,
) -> _Result:
    target = f"127.0.0.1:{port}"
    endpoint = f"http://{target}{path}"
    timeout = TIMEOUT.total_seconds()
    started = time.monotonic()
    client = httpx.Client(
        transport=transport,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    )
    try:
        try:
            upstream = client.build_request(
                method, endpoint, headers=dict(headers), content=body
            )
            response = client.send(upstream, stream=True)
        except httpx.TimeoutException:
            return _gateway_failure(method, path, headers, timed_out=True)
        except httpx.HTTPError:
            return _gateway_failure(method, path, headers, timed_out=False)
        try:
            result_headers = _response_headers(response, target, public_url)
            if method == "HEAD":
                return _Result(response.status_code, result_headers, b"")
            chunks: list[bytes] = []
            total = 0
            truncated = False
            timed_out = False
            try:
                for chunk in response.iter_bytes():
                    if time.monotonic() - started >= timeout:
                        timed_out = True
                        truncated = True
                        break
                    remaining = MAX_RESPONSE_BYTES - total
                    if remaining <= 0:
                        truncated = True
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total = MAX_RESPONSE_BYTES
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)
            except httpx.TimeoutException:
                timed_out = True
                truncated = True
            except httpx.HTTPError:
                truncated = True
            if not truncated and _body_short(response, total):
                truncated = True
            return _Result(
                response.status_code,
                result_headers,
                b"".join(chunks),
                truncated=truncated,
                timed_out=timed_out,
            )
        finally:
            response.close()
    finally:
        client.close()


def _body_short(response: httpx.Response, received: int) -> bool:
    """Report a declared body that ended before its announced length.

    An encoded response is skipped because the decoded length differs from the
    compressed Content-Length. Responses that cannot carry a body are skipped.
    """
    if response.status_code < 200 or response.status_code in (204, 304):
        return False
    encoding = response.headers.get("content-encoding", "").strip().lower()
    if encoding not in ("", "identity"):
        return False
    raw_length = response.headers.get("content-length")
    if raw_length is None:
        return False
    try:
        length = int(raw_length)
    except ValueError:
        return False
    return length > received


def _response_headers(
    response: httpx.Response, target: str, public_url: str
) -> dict[str, list[str]]:
    headers = _group_headers(response.headers)
    if "location" in headers:
        locations: list[str] = []
        for value in headers["location"]:
            confined = _confine_location(value, target, public_url)
            if confined is not None:
                locations.append(confined)
        if locations:
            headers["location"] = locations
        else:
            headers.pop("location", None)
    for name in _PLATFORM_HEADERS:
        headers.pop(name, None)
    for name, value in _PLATFORM_HEADERS.items():
        headers[name] = [value]
    _ensure_vary(headers, "Cookie")
    return headers


def _confine_location(
    location: str, target: str, public_url: str
) -> str | None:
    try:
        parsed = urlsplit(location)
    except ValueError:
        return location
    if parsed.netloc != target:
        return location
    if public_url:
        try:
            origin = urlsplit(public_url)
        except ValueError:
            origin = None
        if (
            origin is not None
            and origin.scheme in ("http", "https")
            and origin.netloc
            and "@" not in origin.netloc
        ):
            return urlunsplit(
                (
                    origin.scheme,
                    origin.netloc,
                    parsed.path,
                    parsed.query,
                    parsed.fragment,
                )
            )
    return None


def _ensure_vary(headers: dict[str, list[str]], token: str) -> None:
    parts: list[str] = []
    for value in headers.get("vary", []):
        parts.extend(
            part.strip() for part in value.split(",") if part.strip()
        )
    if not any(part.casefold() == token.casefold() for part in parts):
        parts.append(token)
    headers["vary"] = [", ".join(parts)]


def _unavailable_result(method: str) -> _Result:
    body = b"" if method == "HEAD" else (
        "<!doctype html><html><head><title>App unavailable</title></head>"
        f"<body><p>{APP_UNAVAILABLE}</p></body></html>"
    ).encode()
    return _Result(
        503,
        _platform_result_headers("text/html; charset=utf-8"),
        body,
    )


def _not_found_result(method: str) -> _Result:
    body = b"" if method == "HEAD" else b"Not found\n"
    return _Result(
        404,
        _platform_result_headers("text/plain; charset=utf-8"),
        body,
    )


def _gateway_failure(
    method: str,
    path: str,
    headers: Mapping[str, str],
    *,
    timed_out: bool,
) -> _Result:
    empty = method == "HEAD"
    if _wants_json(path, _accept(headers)):
        body = b"" if empty else (
            json.dumps({"error": APP_UNAVAILABLE}) + "\n"
        ).encode()
        content_type = "application/json"
    else:
        body = b"" if empty else (
            "<!doctype html><html><head><title>App unavailable</title></head>"
            f"<body><p>{APP_UNAVAILABLE}</p></body></html>"
        ).encode()
        content_type = "text/html; charset=utf-8"
    return _Result(
        502,
        _platform_result_headers(content_type),
        body,
        timed_out=timed_out,
    )


def _platform_result_headers(content_type: str) -> dict[str, list[str]]:
    headers = {"content-type": [content_type]}
    for name, value in _PLATFORM_HEADERS.items():
        headers[name] = [value]
    headers["vary"] = ["Cookie"]
    return headers


def _wants_json(path: str, accept: str) -> bool:
    return path == "/api" or path.startswith("/api/") or (
        "application/json" in accept.lower()
    )


def _accept(headers: Mapping[str, str]) -> str:
    for name, value in headers.items():
        if name.lower() == "accept":
            return value
    return ""


def _authorized_for_use(
    db: Database, actor: catalog.Actor, app_id: str
) -> _AppRow:
    with db.read() as session:
        row = _load(session, app_id)
        if (
            actor.user_id == 0
            or actor.workspace_id == 0
            or row.workspace_id != actor.workspace_id
        ):
            raise catalog.AppNotFound("That app was not found.")
        if not actor.can_use:
            raise catalog.NotCreator(
                "This credential does not grant app access."
            )
        catalog.check_user_workspace(
            session, actor.user_id, actor.workspace_id
        )
        if row.deleted_at is not None:
            raise catalog.AppNotFound("That app was not found.")
        return _row(row)


def _load_row(db: Database, app_id: str) -> _AppRow:
    with db.read() as session:
        return _row(_load(session, app_id))


def _load(session: Session, app_id: str) -> models.App:
    row = session.get(models.App, app_id) if app_id else None
    if row is None:
        raise catalog.AppNotFound("That app was not found.")
    return row


def _read_after(
    db: Database, actor: catalog.Actor, app_id: str
) -> UseView | None:
    try:
        return get_for_use(db, actor, app_id)
    except Exception:  # noqa: BLE001 - the before values stand on a read failure
        return None


def _row(row: models.App) -> _AppRow:
    return _AppRow(
        id=row.id,
        name=row.name,
        origin=row.origin,
        workspace_id=row.workspace_id,
        creator_id=row.creator_id,
        public=bool(row.public),
        current_version=row.current_version,
        digest=row.digest,
        desired=row.desired,
        state=row.state,
        active_version=row.active_version,
        active_digest=row.active_digest,
        port=row.port,
        runtime_outcome=row.runtime_outcome,
        deleted_at=row.deleted_at,
    )


def _deleting(row: models.App | _AppRow) -> bool:
    return row.desired == "deleted" or row.deleted_at is not None


def _status(row: _AppRow) -> str:
    if (
        row.current_version == 0
        and not _deleting(row)
        and row.desired == "running"
    ):
        return "empty"
    return row.state


def _group_headers(
    headers: (
        httpx.Headers
        | Mapping[str, str | Sequence[str]]
        | Iterable[tuple[str, str]]
    ),
) -> dict[str, list[str]]:
    if isinstance(headers, httpx.Headers):
        items = headers.multi_items()
    elif isinstance(headers, Mapping):
        items = []
        for name, value in headers.items():
            if isinstance(value, str):
                items.append((name, value))
            else:
                for item in value:
                    items.append((name, item))
    else:
        items = list(headers)
    out: dict[str, list[str]] = {}
    for name, value in items:
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        out.setdefault(name.lower(), []).append(value)
    return out


def _first_header(
    headers: Mapping[str, Sequence[str]], name: str
) -> str:
    values = headers.get(name)
    return values[0] if values else ""


def _canonical_header(name: str) -> str:
    return "-".join(
        part[:1].upper() + part[1:].lower() for part in name.split("-")
    )


def _encoded_length(size: int) -> int:
    return ((size + 2) // 3) * 4


def _put_optional(out: dict[str, object], name: str, value: object) -> None:
    if value:
        out[name] = value
