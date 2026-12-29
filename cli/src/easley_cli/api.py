"""Client for the public Easley ``/api/v1`` wire contract."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Protocol
from urllib.parse import quote, urlencode, urlsplit

from . import types
from .errors import LoginRequired
from .transport import Response, Transport, TransportError, UrllibTransport

API_PATH = "/api/v1"
API_VERSION = "v1"
READ_SCOPE = "apps:read"
ACTIVE_SCOPE = "apps:manage"
USE_SCOPE = "apps:use"
WORKSPACE_APP_LIMIT_REACHED = "workspace_app_limit_reached"
MAX_JSON_RESPONSE = 32 << 20
MAX_ERROR_BODY = 16 << 10

_BARE_HOST = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?" r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)


class ApiError(Exception):
    """A safe server error with stable code and request identity."""

    def __init__(
        self,
        status: int,
        code: str = "",
        message: str = "",
        request_id: str = "",
        retryable: bool = False,
    ):
        self.status = status
        self.code = code or f"http_{status}"
        self.message = message or _STATUS_TEXT.get(status, "")
        self.request_id = request_id
        self.retryable = retryable
        super().__init__(self.__str__())

    def __str__(self) -> str:
        text = f"easley API: HTTP {self.status}"
        if self.code:
            text += f" {self.code}"
        if self.message:
            text += f": {self.message}"
        if self.request_id:
            text += f" (request {self.request_id})"
        return text


_STATUS_TEXT = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    409: "Conflict",
    410: "Gone",
    413: "Request Entity Too Large",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


def error_code(error: BaseException) -> str:
    return error.code if isinstance(error, ApiError) else ""


def http_status(error: BaseException) -> int:
    return error.status if isinstance(error, ApiError) else 0


def retryable(error: BaseException) -> bool:
    return bool(error.retryable) if isinstance(error, ApiError) else False


def normalize_server(raw: str) -> str:
    """Validate and normalize an installation origin."""
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("server URL is required")
    if raw.endswith("?") or "#" in raw:
        raise ValueError("server URL must not contain a query or fragment")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ValueError("server URL must be a canonical origin") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"https", "http"}:
        raise ValueError(
            "server URL must use https, or http for a loopback development server"
        )
    if not parts.netloc:
        raise ValueError("server URL must be an absolute hierarchical origin")
    if parts.username is not None or parts.password is not None:
        raise ValueError("server URL must not contain user information")
    if parts.query:
        raise ValueError("server URL must not contain a query")
    if parts.fragment:
        raise ValueError("server URL must not contain a fragment")
    if parts.path not in {"", "/"}:
        raise ValueError("server URL must be an origin without a path")
    try:
        host = parts.hostname or ""
    except ValueError as exc:
        raise ValueError("server URL has an invalid host") from exc
    if not host:
        raise ValueError("server URL must include a host")
    if parts.netloc.endswith(":"):
        raise ValueError("server URL must not contain an empty port")
    if host.endswith("."):
        raise ValueError("server URL must not use a trailing dot in the host")
    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not _BARE_HOST.match(host):
            raise ValueError("server URL has an invalid host") from None
        last = host.rsplit(".", 1)[-1]
        if last and last.isdigit():
            raise ValueError("server URL must not use a numeric or obfuscated IP host")
    if (
        scheme == "http"
        and host != "localhost"
        and not (ip is not None and ip.is_loopback)
    ):
        raise ValueError(
            "plain HTTP is only accepted for a loopback development server"
        )
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("server URL port must be between 1 and 65535") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("server URL port must be between 1 and 65535")
    host_part = str(ip) if ip is not None else host
    if ":" in host_part:
        host_part = f"[{host_part}]"
    origin = f"{scheme}://{host_part}"
    if port is not None and not (
        (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    ):
        origin += f":{port}"
    return origin


class TokenSource(Protocol):
    def access_token(self) -> str: ...


def _pair(key: str, value: Any) -> tuple[str, str]:
    if isinstance(value, bool):
        return key, "true" if value else "false"
    return key, str(value)


def encode_query(values: dict[str, Any] | None) -> str:
    if not values:
        return ""
    pairs = sorted(_pair(key, value) for key, value in values.items())
    return urlencode(pairs)


def _decode(body: bytes) -> dict:
    if not body:
        return {}
    try:
        value = json.loads(body[:MAX_JSON_RESPONSE])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid JSON response") from exc
    return value if isinstance(value, dict) else {}


def _request_body(value: dict) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class Client:
    def __init__(
        self,
        server: str,
        tokens: TokenSource | None = None,
        transport: Transport | None = None,
        *,
        user_agent: str = "easley-cli/1",
        timeout: float = 60.0,
    ):
        self._base = normalize_server(server)
        self.tokens = tokens
        self.transport: Transport = transport or UrllibTransport()
        self.user_agent = user_agent
        self.timeout = timeout

    def base_url(self) -> str:
        return self._base

    def _send(
        self,
        method: str,
        path: str,
        query: dict[str, Any] | None = None,
        body: bytes | None = None,
        content_type: str = "",
        *,
        timeout: float | None = None,
    ) -> Response:
        target = self._base + API_PATH + path
        encoded = encode_query(query)
        if encoded:
            target += "?" + encoded
        headers = {"Accept": "application/json"}
        if content_type:
            headers["Content-Type"] = content_type
        if self.user_agent:
            headers["User-Agent"] = self.user_agent
        if self.tokens is not None:
            token = self.tokens.access_token()
            if not token:
                raise LoginRequired("not logged in: the context has no access token")
            headers["Authorization"] = f"Bearer {token}"
        request_timeout = self.timeout if timeout is None else min(self.timeout, timeout)
        try:
            response = self.transport(method, target, headers, body, request_timeout)
        except TransportError as exc:
            message = f"easley API {method} {path}: {exc}"
            cause = exc.__cause__
            if isinstance(getattr(cause, "reason", cause), TimeoutError):
                raise TimeoutError(message) from exc
            raise TransportError(message) from exc
        if not 200 <= response.status < 300:
            raise _read_error(response)
        return response

    def _get(self, path: str, query: dict[str, Any] | None = None) -> dict:
        return _decode(self._send("GET", path, query).body)

    def _json(
        self,
        method: str,
        path: str,
        payload: dict,
        query: dict[str, Any] | None = None,
    ) -> dict:
        response = self._send(
            method, path, query, _request_body(payload), "application/json"
        )
        return _decode(response.body)

    # Capabilities and identity.

    def capabilities(self) -> types.Capabilities:
        return types.Capabilities.from_mapping(self._get("/capabilities"))

    def me(self) -> types.Me:
        return types.Me.from_mapping(self._get("/me"))

    def exchange_handoff(self, handoff_code: str) -> types.HandoffGrant:
        value = self._json(
            "POST", "/auth/exchange", {"handoff_code": handoff_code}
        )
        return types.HandoffGrant.from_mapping(value)

    # Apps.

    def list_apps(self, cursor: str = "", limit: int = 0) -> types.AppsResponse:
        query: dict[str, Any] = {}
        if limit > 0:
            query["limit"] = limit
        if cursor:
            query["cursor"] = cursor
        return types.AppsResponse.from_mapping(self._get("/apps", query))

    def create_app(
        self, name: str, request_id: str, request_created_at: str
    ) -> types.App:
        value = self._json(
            "POST",
            "/apps",
            {
                "name": name,
                "request_id": request_id,
                "request_created_at": request_created_at,
            },
        )
        try:
            return types.App.from_mapping(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("app response contained invalid data") from exc

    def get_app(self, app_id: str) -> types.App:
        value = self._get(f"/apps/{quote(app_id, safe='')}")
        if value.get("app_id") != app_id:
            raise ValueError("app response did not identify the requested app")
        if (
            not isinstance(value.get("availability"), str)
            or not value["availability"]
            or any(
                type(value.get(field)) is not int or value[field] < 0
                for field in ("source_version", "active_version", "control_revision")
            )
        ):
            raise ValueError("app response did not contain valid release and revision fields")
        return types.App.from_mapping(value)

    def issue_app_access(self, app_id: str) -> types.AppAccess:
        value = self._json("POST", f"/apps/{quote(app_id, safe='')}/access", {})
        return types.AppAccess.from_mapping(value)

    def request_app(
        self,
        app_id: str,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str = "",
        encoding: str = "",
    ) -> types.AppResponse:
        payload: dict[str, Any] = {"method": method, "path": path}
        if headers:
            payload["headers"] = headers
        if body:
            payload["body"] = body
        if encoding:
            payload["encoding"] = encoding
        value = self._json("POST", f"/apps/{quote(app_id, safe='')}/requests", payload)
        return types.AppResponse.from_mapping(value)

    def set_visibility(
        self, app_id: str, public: bool, expected_revision: int
    ) -> types.App:
        value = self._json(
            "PUT",
            f"/apps/{quote(app_id, safe='')}/visibility",
            {"public": public, "expected_revision": expected_revision},
        )
        return types.App.from_mapping(value)

    def set_team_editing(
        self, app_id: str, control_revision: int, enabled: bool
    ) -> types.App:
        value = self._json(
            "PUT",
            f"/apps/{quote(app_id, safe='')}/team-editing",
            {"control_revision": control_revision, "enabled": enabled},
        )
        return types.App.from_mapping(value)

    def history(
        self, app_id: str, before_version: int = 0, limit: int = 0
    ) -> types.HistoryPage:
        query: dict[str, Any] = {}
        if before_version > 0:
            query["before_version"] = before_version
        if limit > 0:
            query["limit"] = limit
        return types.HistoryPage.from_mapping(
            self._get(f"/apps/{quote(app_id, safe='')}/history", query)
        )

    def restore(
        self,
        app_id: str,
        version: int,
        base_version: int,
        request_id: str,
        request_created_at: str,
    ) -> types.PublishResult:
        response = self._send(
            "POST",
            f"/apps/{quote(app_id, safe='')}/restore",
            body=_request_body(
                {
                    "version": version,
                    "base_version": base_version,
                    "request_id": request_id,
                    "request_created_at": request_created_at,
                }
            ),
            content_type="application/json",
        )
        publish = _decode(response.body)
        accepted_version = publish.get("version")
        submission_id = publish.get("submission_id")
        requested = publish.get("deployment_requested")
        if (
            publish.get("app_id") != app_id
            or type(accepted_version) is not int
            or accepted_version != base_version + 1
            or not isinstance(submission_id, str)
            or not submission_id.strip()
            or publish.get("source_outcome") != "accepted"
            or type(publish.get("replayed")) is not bool
            or type(requested) is not bool
        ):
            raise ValueError("restore response did not identify the accepted source")
        location = response.header("Location")
        location_id = _operation_id_from_location(location, app_id)
        operation_id = publish.get("deployment_operation_id", location_id)
        if (
            type(operation_id) is not int
            or operation_id < 0
            or requested != (operation_id > 0)
            or (location and (not location_id or location_id != operation_id))
        ):
            raise ValueError("restore response contained an invalid deployment reference")
        return types.PublishResult(
            publish=publish, status=response.status, operation_id=operation_id
        )

    def app_action(
        self,
        app_id: str,
        action: str,
        expected_revision: int,
        request_id: str,
        request_created_at: str,
    ) -> types.Operation:
        if action not in {"start", "stop", "delete", "retry"}:
            raise ValueError(f"unknown app action {action!r}")
        response = self._send(
            "POST",
            f"/apps/{quote(app_id, safe='')}/{action}",
            body=_request_body({
                "expected_revision": expected_revision,
                "request_id": request_id,
                "request_created_at": request_created_at,
            }),
            content_type="application/json",
        )
        operation = _read_operation(_decode(response.body), app_id, kind=action)
        location = response.header("Location")
        if location and _operation_id_from_location(location, app_id) != operation.id:
            raise ValueError("lifecycle response contained conflicting operation references")
        return operation

    def get_operation(
        self, app_id: str, operation_id: int, *, timeout: float | None = None,
        kind: str = "", source_version: int = 0,
    ) -> types.Operation:
        path = f"/apps/{quote(app_id, safe='')}/operations/{operation_id}"
        value = _decode(self._send("GET", path, timeout=timeout).body)
        return _read_operation(value, app_id, operation_id, kind, source_version)

    def list_operations(
        self,
        app_id: str,
        before_operation_id: int = 0,
        limit: int = 50,
    ) -> types.OperationsPage:
        query: dict[str, Any] = {}
        if before_operation_id > 0:
            query["before_operation_id"] = before_operation_id
        if limit > 0:
            query["limit"] = limit
        return types.OperationsPage.from_mapping(
            self._get(f"/apps/{quote(app_id, safe='')}/operations", query)
        )

    # Source.

    def current_source(
        self,
        app_id: str,
        version: int = 0,
        limit: int = 0,
        cursor: str = "",
    ) -> dict:
        query: dict[str, Any] = {}
        if version > 0:
            query["version"] = version
        if limit > 0:
            query["limit"] = limit
        if cursor:
            query["cursor"] = cursor
        return self._get(f"/apps/{quote(app_id, safe='')}/source", query)

    def source_file(
        self,
        app_id: str,
        path: str,
        version: int = 0,
        offset: int = 0,
        max_bytes: int = 0,
        encoding: str = "",
        stored_sha256: str = "",
    ) -> dict:
        query: dict[str, Any] = {"path": path}
        if version > 0:
            query["version"] = version
        if offset > 0:
            query["offset"] = offset
        if max_bytes > 0:
            query["max_bytes"] = max_bytes
        if encoding:
            query["encoding"] = encoding
        if stored_sha256:
            query["stored_sha256"] = stored_sha256
        return self._get(f"/apps/{quote(app_id, safe='')}/source/file", query)

    # Submissions and uploads.

    def begin_submission(
        self,
        app_id: str,
        mode: str,
        base_version: int,
        request_id: str,
        request_created_at: str,
    ) -> types.Submission:
        value = self._json(
            "POST",
            f"/apps/{quote(app_id, safe='')}/submissions",
            {
                "mode": mode,
                "base_version": base_version,
                "request_id": request_id,
                "request_created_at": request_created_at,
            },
        )
        return types.Submission.from_mapping(value)

    def inspect_submission_section(
        self,
        submission_id: str,
        section: str = "",
        cursor: str = "",
        limit: int = 0,
        receipt_method: str = "",
        receipt_request_id: str = "",
        receipt_cursor: str = "",
    ) -> types.Inspection:
        query: dict[str, Any] = {}
        if section:
            query["section"] = section
        if cursor:
            query["cursor"] = cursor
        if limit > 0:
            query["limit"] = limit
        if receipt_method:
            query["receipt_method"] = receipt_method
        if receipt_request_id:
            query["receipt_request_id"] = receipt_request_id
        if receipt_cursor:
            query["receipt_cursor"] = receipt_cursor
        return types.Inspection.from_mapping(
            self._get(f"/submissions/{quote(submission_id, safe='')}", query)
        )

    def inspect_submission(self, submission_id: str) -> types.Inspection:
        return self.inspect_submission_section(submission_id, section="files")

    def inspect_receipt(
        self,
        submission_id: str,
        method: str,
        request_id: str,
        cursor: str = "",
        limit: int = 0,
    ) -> types.Inspection:
        return self.inspect_submission_section(
            submission_id,
            section="receipt",
            receipt_method=method,
            receipt_request_id=request_id,
            receipt_cursor=cursor,
            limit=limit,
        )

    def validate_submission(
        self, submission_id: str, expected_revision: int
    ) -> types.Validation:
        value = self._json(
            "POST",
            f"/submissions/{quote(submission_id, safe='')}/validate",
            {"expected_revision": expected_revision},
        )
        return types.Validation.from_mapping(value)

    def publish_submission(
        self,
        submission_id: str,
        expected_revision: int,
        request_id: str,
        *,
        app_id: str,
        version: int,
    ) -> types.PublishResult:
        response = self._send(
            "POST",
            f"/submissions/{quote(submission_id, safe='')}/publish",
            body=_request_body(
                {
                    "expected_revision": expected_revision,
                    "request_id": request_id,
                }
            ),
            content_type="application/json",
        )
        publish = _decode(response.body)
        accepted_version = publish.get("version")
        app = publish.get("app")
        if (
            publish.get("app_id") != app_id
            or publish.get("submission_id") != submission_id
            or type(accepted_version) is not int
            or accepted_version != version
            or publish.get("source_outcome") != "accepted"
            or type(publish.get("replayed")) is not bool
            or not isinstance(app, dict)
            or app.get("app_id") != app_id
        ):
            raise ValueError("publish response did not identify the accepted source")
        location = response.header("Location")
        location_id = _operation_id_from_location(location, app_id)
        operation_id = publish.get("deployment_operation_id", location_id)
        if (
            type(operation_id) is not int
            or operation_id < 0
            or publish.get("deployment_requested") is not (operation_id > 0)
            or (location and (not location_id or location_id != operation_id))
        ):
            raise ValueError("publish response contained an invalid deployment reference")
        return types.PublishResult(
            publish=publish, status=response.status, operation_id=operation_id
        )

    def cancel_submission(
        self,
        submission_id: str,
        expected_revision: int,
        request_id: str,
    ) -> types.Cancel:
        value = self._json(
            "POST",
            f"/submissions/{quote(submission_id, safe='')}/cancel",
            {
                "expected_revision": expected_revision,
                "request_id": request_id,
            },
        )
        return types.Cancel.from_mapping(value)

    def open_upload(
        self,
        submission_id: str,
        path: str,
        expected_size: int,
        expected_sha256: str,
        expected_revision: int,
        request_id: str,
    ) -> types.OpenUpload:
        value = self._json(
            "POST",
            f"/submissions/{quote(submission_id, safe='')}/files",
            {
                "path": path,
                "expected_size": expected_size,
                "expected_sha256": expected_sha256,
                "expected_revision": expected_revision,
                "request_id": request_id,
            },
        )
        return types.OpenUpload.from_mapping(value)

    def append_upload_chunk(
        self,
        submission_id: str,
        upload_id: str,
        offset: int,
        expected_revision: int,
        complete: bool,
        chunk: bytes,
    ) -> types.UploadChunk:
        response = self._send(
            "PUT",
            f"/submissions/{quote(submission_id, safe='')}"
            f"/uploads/{quote(upload_id, safe='')}",
            {
                "offset": offset,
                "expected_revision": expected_revision,
                "complete": complete,
            },
            chunk,
            "application/octet-stream",
        )
        return types.UploadChunk.from_mapping(_decode(response.body))


def _read_operation(
    value: dict, app_id: str, operation_id: int = 0, kind: str = "",
    source_version: int = 0,
) -> types.Operation:
    returned_id = value.get("id")
    returned_kind = value.get("kind")
    returned_version = value.get("source_version", 0)
    if (
        type(returned_id) is not int
        or returned_id <= 0
        or (operation_id and returned_id != operation_id)
        or value.get("app_id") != app_id
        or not isinstance(returned_kind, str)
        or not returned_kind
        or (kind and returned_kind != kind)
        or type(returned_version) is not int
        or returned_version < 0
        or (source_version and "source_version" in value and returned_version != source_version)
        or value.get("state") not in (
            "queued", "running", "completed", "failed", "skipped", "cancelled",
        )
    ):
        raise ValueError("operation response did not match the requested operation")
    try:
        operation = types.Operation.from_mapping(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("operation response contained invalid data") from exc
    assert operation is not None
    if "source_version" not in value:
        operation.source_version = source_version
    return operation


def _read_error(response: Response) -> ApiError:
    body = response.body[:MAX_ERROR_BODY]
    code = ""
    message = ""
    request_id = ""
    is_retryable = False
    if body:
        try:
            envelope = json.loads(body)
            error = envelope.get("error") or {}
            code = str(error.get("code") or "")
            message = str(error.get("message") or "")
            request_id = str(error.get("request_id") or "")
            is_retryable = bool(error.get("retryable"))
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            pass
    return ApiError(
        response.status,
        code=code,
        message=message,
        request_id=request_id,
        retryable=is_retryable,
    )


def _operation_id_from_location(location: str, app_id: str) -> int:
    if not location:
        return 0
    try:
        path = urlsplit(location).path
    except ValueError:
        return 0
    parts = path.strip("/").split("/")
    for index in range(len(parts) - 3):
        if parts[index] != "apps":
            continue
        if app_id and parts[index + 1] != app_id:
            continue
        if parts[index + 2] != "operations":
            continue
        try:
            value = int(parts[index + 3])
        except ValueError:
            continue
        if value > 0:
            return value
    return 0
