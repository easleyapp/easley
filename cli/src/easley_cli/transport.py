"""HTTP transport seam used by the API and OAuth clients.

Redirects are never followed. Production code uses :class:`UrllibTransport`;
tests inject an in-memory callable that returns :class:`Response` values.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from urllib import error, request

_MAX_RESPONSE_BYTES = 32 << 20
_MAX_ERROR_BYTES = 16 << 10


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    body: bytes

    def header(self, name: str) -> str:
        wanted = name.lower()
        for key, value in self.headers.items():
            if key.lower() == wanted:
                return value
        return ""


class TransportError(OSError):
    """The request could not be completed at the transport layer."""


class Transport(Protocol):
    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> Response: ...


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class UrllibTransport:
    """Standard-library transport with redirects disabled."""

    def __init__(self, timeout: float = 60.0):
        self.timeout = timeout
        self._opener = request.build_opener(_NoRedirect())

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> Response:
        req = request.Request(url, data=body, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                body = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(body) > _MAX_RESPONSE_BYTES:
                    raise TransportError("response exceeds the size limit")
                return Response(
                    status=resp.status,
                    headers=dict(resp.headers.items()),
                    body=body,
                )
        except error.HTTPError as exc:
            with exc:
                return Response(
                    status=exc.code,
                    headers=dict(exc.headers.items()) if exc.headers else {},
                    body=exc.read(_MAX_ERROR_BYTES),
                )
        except (error.URLError, TimeoutError, OSError) as exc:
            raise TransportError(str(getattr(exc, "reason", exc))) from exc
