"""Concrete infrastructure adapters for custom-domain checks.

This module supplies the production implementations that
:mod:`easley_core.domains` deliberately leaves injected:

* :class:`Cloudflare` manages one exact non-wildcard custom hostname under a
  Cloudflare for SaaS zone. The API token is supplied at construction time and
  never appears in an error, log record or repr.
* :class:`SystemDNS` resolves the TXT ownership proof and the public addresses
  used by route checks through the host resolver. Lookups are bounded and
  classify authoritative negatives separately from temporary failures.
* :class:`PinnedRouteTransport` connects an HTTPS probe only to the addresses
  that the route verifier already resolved and validated, while TLS verifies the
  original hostname. It refuses redirects and reads a bounded response.

No module reads credentials from the environment and no module writes
diagnostics. Callers inject fake transports and resolvers in tests.
"""

from __future__ import annotations

import email.utils
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from .dnsproof import DNSNotFound, DNSTemporary
from .errors import Code, Problem, problem, temporary_problem
from .hostname import normalize_hostname
from .provider import (
    Registration,
    RegistrationRequest,
    RevalidateRequest,
    ValidationError,
    ValidationRecord,
)

__all__ = [
    "DEFAULT_CLOUDFLARE_BASE",
    "DEFAULT_CLOUDFLARE_TIMEOUT",
    "MAX_PROVIDER_BODY",
    "Cloudflare",
    "CloudflareConfig",
    "PinnedRouteTransport",
    "SystemDNS",
    "pinned_route_transport",
]

DEFAULT_CLOUDFLARE_BASE = "https://api.cloudflare.com/client/v4"
DEFAULT_CLOUDFLARE_TIMEOUT = timedelta(seconds=10)
MAX_PROVIDER_BODY = 1 << 20
_DEFAULT_BASE_BACKOFF = timedelta(milliseconds=500)
_DEFAULT_MAX_BACKOFF = timedelta(seconds=5)
_MAX_HEADER_BYTES = 32 << 10
_MAX_TXT_BODY = 16 << 10
_MAX_TXT_RECORDS = 128
_DEFAULT_DNS_TIMEOUT = timedelta(seconds=5)

_ZONE_ID_PATTERN = re.compile(r"[0-9a-fA-F]{32}")
_PROVIDER_ID_PATTERN = re.compile(r"[A-Za-z0-9-]{1,128}")


# ---------------------------------------------------------------------------
# Cloudflare custom-hostname provider
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CloudflareConfig:
    """Configuration for one Cloudflare for SaaS zone.

    ``transport`` is injected by tests; production leaves it ``None`` so the
    adapter builds a private HTTPS client. ``sleep`` replaces the retry wait.
    """

    zone_id: str
    api_token: str = field(repr=False)
    base_url: str = DEFAULT_CLOUDFLARE_BASE
    transport: httpx.BaseTransport | None = None
    timeout: timedelta = DEFAULT_CLOUDFLARE_TIMEOUT
    max_attempts: int = 3
    base_backoff: timedelta = _DEFAULT_BASE_BACKOFF
    max_backoff: timedelta = _DEFAULT_MAX_BACKOFF
    sleep: Callable[[float], None] | None = None


class Cloudflare:
    """Standard HTTP adapter for custom hostnames under one zone.

    A create is never retried because the free-plan API has no idempotency
    key. An unreadable or failed POST raises
    :attr:`~easley_core.domains.errors.Code.PROVIDER_AMBIGUOUS` so the caller
    fails closed instead of adopting or duplicating a registration.
    """

    def __init__(self, config: CloudflareConfig) -> None:
        if _ZONE_ID_PATTERN.fullmatch(config.zone_id) is None:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("cloudflare zone id is malformed"),
            )
        if not config.api_token or config.api_token.strip() != config.api_token:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("cloudflare api token is missing or malformed"),
            )
        base = urlsplit(config.base_url or DEFAULT_CLOUDFLARE_BASE)
        try:
            base_port = base.port
        except ValueError:
            base_port = -1
        if (
            base.scheme != "https"
            or not base.hostname
            or base_port == -1
            or base.username is not None
            or base.password is not None
            or base.query
            or base.fragment
        ):
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("cloudflare base url must be an https origin"),
            )
        self._base = base
        self._base_path = base.path.rstrip("/")
        self._zone_id = config.zone_id
        self._token = config.api_token
        timeout = config.timeout
        if timeout <= timedelta(0) or timeout > DEFAULT_CLOUDFLARE_TIMEOUT:
            timeout = DEFAULT_CLOUDFLARE_TIMEOUT
        self._timeout = timeout
        self._max_attempts = (
            config.max_attempts if config.max_attempts > 0 else 3
        )
        base_backoff = config.base_backoff
        if base_backoff <= timedelta(0):
            base_backoff = _DEFAULT_BASE_BACKOFF
        max_backoff = config.max_backoff
        if max_backoff <= timedelta(0):
            max_backoff = _DEFAULT_MAX_BACKOFF
        if max_backoff < base_backoff:
            max_backoff = base_backoff
        self._base_backoff = base_backoff
        self._max_backoff = max_backoff
        self._sleep = config.sleep or time.sleep
        self._client = httpx.Client(
            transport=config.transport,
            timeout=timeout.total_seconds(),
            follow_redirects=False,
            trust_env=False,
            verify=_tls_context(),
            headers={"Accept-Encoding": "identity"},
        )

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> Cloudflare:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- provider contract ------------------------------------------------

    def create(self, request: RegistrationRequest) -> Registration:
        """Register one exact hostname with TXT DV and minimum TLS 1.2."""
        host = normalize_hostname(request.hostname)
        body = {
            "hostname": host,
            "ssl": {
                "type": "dv",
                "method": "txt",
                "wildcard": False,
                "settings": {"min_tls_version": "1.2"},
            },
        }
        result, _ = self._call(
            "POST", self._endpoint("custom_hostnames"), body=body, retryable=False
        )
        item = result if isinstance(result, dict) else {}
        registration = _registration(item)
        if not registration.id:
            raise problem(
                Code.PROVIDER_AMBIGUOUS,
                ValueError("provider create returned no id"),
            )
        if not registration.incomplete:
            return registration
        try:
            return self.get(registration.id)
        except Problem:
            return registration

    def get(self, registration_id: str) -> Registration:
        """Read the current hostname and certificate state."""
        if _PROVIDER_ID_PATTERN.fullmatch(registration_id) is None:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("provider registration id is malformed"),
            )
        result, _ = self._call(
            "GET",
            self._endpoint("custom_hostnames", registration_id),
            retryable=True,
        )
        if result is not None and not isinstance(result, dict):
            raise temporary_problem(
                Code.PROVIDER_UNAVAILABLE,
                ValueError("decode provider response"),
            )
        return _registration(result if isinstance(result, dict) else {})

    def list_by_hostname(
        self, hostname: str, limit: int
    ) -> list[Registration]:
        """Return bounded exact-hostname candidates for recovery."""
        host = normalize_hostname(hostname)
        if limit <= 0 or limit > 50:
            limit = 50
        if limit < 5:
            limit = 5
        query = {
            "hostname.exact": host,
            "per_page": str(limit),
            "page": "1",
        }
        result, info = self._call(
            "GET",
            self._endpoint("custom_hostnames"),
            params=query,
            retryable=True,
        )
        if result is None:
            items: list[Any] = []
        elif isinstance(result, list):
            items = result
        else:
            raise temporary_problem(
                Code.PROVIDER_UNAVAILABLE,
                ValueError("decode provider response"),
            )
        try:
            total_pages = int(info.get("total_pages", 0) or 0)
        except (TypeError, ValueError):
            raise temporary_problem(
                Code.PROVIDER_UNAVAILABLE,
                ValueError("decode provider response"),
            ) from None
        if total_pages > 1:
            raise problem(
                Code.PROVIDER_AMBIGUOUS,
                ValueError("provider hostname lookup spans multiple pages"),
            )
        out: list[Registration] = []
        for item in items:
            if not isinstance(item, dict):
                raise temporary_problem(
                    Code.PROVIDER_UNAVAILABLE,
                    ValueError("decode provider response"),
                )
            registration = _registration(item)
            if registration.hostname == host:
                out.append(registration)
        return out

    def revalidate(
        self, registration_id: str, request: RevalidateRequest
    ) -> Registration:
        """Request a supported validation method or TLS setting change."""
        if _PROVIDER_ID_PATTERN.fullmatch(registration_id) is None:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("provider registration id is malformed"),
            )
        method = request.method.strip()
        min_tls = request.min_tls_version.strip()
        if method not in ("", "txt", "http", "email"):
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("unsupported certificate validation method"),
            )
        if min_tls not in ("", "1.0", "1.1", "1.2", "1.3"):
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("unsupported minimum TLS version"),
            )
        if not method and not min_tls:
            return self.get(registration_id)
        ssl_body: dict[str, Any] = {}
        if method:
            ssl_body["method"] = method
        if min_tls:
            ssl_body["settings"] = {"min_tls_version": min_tls}
        result, _ = self._call(
            "PATCH",
            self._endpoint("custom_hostnames", registration_id),
            body={"ssl": ssl_body},
            retryable=True,
        )
        if result is not None and not isinstance(result, dict):
            raise problem(
                Code.PROVIDER_AMBIGUOUS,
                ValueError("decode provider create response"),
            )
        registration = _registration(result if isinstance(result, dict) else {})
        if registration.incomplete:
            try:
                return self.get(registration.id)
            except Problem:
                return registration
        return registration

    def delete(self, registration_id: str) -> None:
        """Remove one registration and its managed certificates."""
        if _PROVIDER_ID_PATTERN.fullmatch(registration_id) is None:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("provider registration id is malformed"),
            )
        try:
            self._call(
                "DELETE",
                self._endpoint("custom_hostnames", registration_id),
                retryable=True,
            )
        except Problem as exc:
            if exc.code is Code.PROVIDER_NOT_FOUND:
                return
            raise

    # -- request plumbing -------------------------------------------------

    def _endpoint(self, *parts: str) -> str:
        path = self._base_path + "/zones/" + self._zone_id
        for part in parts:
            path += "/" + quote(part, safe="")
        return urlunsplit((self._base.scheme, self._base.netloc, path, "", ""))

    def _call(
        self,
        method: str,
        endpoint: str,
        *,
        params: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        retryable: bool,
    ) -> tuple[Any, dict[str, Any]]:
        payload = None if body is None else _encode_json(body)
        attempts = self._max_attempts if retryable else 1
        attempt = 1
        while True:
            request = self._client.build_request(
                method, endpoint, params=params, content=payload
            )
            request.headers["Authorization"] = "Bearer " + self._token
            request.headers["Accept"] = "application/json"
            if payload is not None:
                request.headers["Content-Type"] = "application/json"
            try:
                response = self._client.send(request, stream=True)
            except httpx.HTTPError as exc:
                if method == "POST":
                    raise problem(
                        Code.PROVIDER_AMBIGUOUS, _request_error(exc)
                    ) from exc
                if attempt < attempts:
                    self._wait(attempt, 0)
                    attempt += 1
                    continue
                raise temporary_problem(
                    Code.PROVIDER_UNAVAILABLE, _request_error(exc)
                ) from exc

            try:
                data = _read_provider_body(response)
            except _ProviderBodyTooLarge:
                if method == "POST":
                    raise problem(
                        Code.PROVIDER_AMBIGUOUS,
                        ValueError("provider create response unreadable"),
                    )
                raise temporary_problem(
                    Code.PROVIDER_UNAVAILABLE,
                    ValueError("provider response unreadable"),
                )
            except httpx.HTTPError as exc:
                if method == "POST":
                    raise problem(
                        Code.PROVIDER_AMBIGUOUS,
                        ValueError("provider create response unreadable"),
                    ) from exc
                raise temporary_problem(
                    Code.PROVIDER_UNAVAILABLE,
                    ValueError("provider response unreadable"),
                ) from exc

            status = response.status_code
            if 200 <= status < 300:
                envelope = _decode_envelope(
                    data, ambiguous=method == "POST"
                )
                if not envelope.get("success"):
                    raise _provider_rejected(envelope.get("errors"))
                result = envelope.get("result")
                info = envelope.get("result_info")
                return result, info if isinstance(info, dict) else {}

            if status == 429:
                delay = _parse_retry_after(
                    response.headers.get("Retry-After", ""),
                    self._base_backoff,
                )
                if delay > self._max_backoff or attempt >= attempts:
                    raise Problem(
                        Code.PROVIDER_RATE_LIMITED,
                        temporary=True,
                        retry_after=delay,
                    )
                self._wait(attempt, delay.total_seconds())
                attempt += 1
                continue

            if status >= 500:
                if method == "POST":
                    raise problem(
                        Code.PROVIDER_AMBIGUOUS,
                        ValueError(f"provider status {status}"),
                    )
                if attempt < attempts:
                    self._wait(attempt, 0)
                    attempt += 1
                    continue
                raise temporary_problem(
                    Code.PROVIDER_UNAVAILABLE,
                    ValueError(f"provider status {status}"),
                )

            if status == 404:
                raise problem(
                    Code.PROVIDER_NOT_FOUND,
                    ValueError(f"provider status {status}"),
                )
            if status == 409:
                raise problem(
                    Code.PROVIDER_CONFLICT,
                    ValueError(f"provider status {status}"),
                )
            if status in (401, 403):
                raise problem(
                    Code.PROVIDER_UNAVAILABLE,
                    ValueError(f"provider status {status}"),
                )
            raise problem(
                Code.PROVIDER_REJECTED,
                ValueError(f"provider status {status}"),
            )

    def _wait(self, attempt: int, delay: float) -> None:
        if delay <= 0:
            delay = (
                self._base_backoff * (2 ** (attempt - 1))
            ).total_seconds()
        if delay > self._max_backoff.total_seconds():
            delay = self._max_backoff.total_seconds()
        self._sleep(delay)


def _encode_json(value: Any) -> bytes:
    try:
        return json.dumps(value, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise problem(
            Code.REQUEST_INVALID, ValueError("encode provider request")
        ) from exc


def _decode_envelope(data: bytes, *, ambiguous: bool) -> dict[str, Any]:
    try:
        envelope = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        if ambiguous:
            raise problem(
                Code.PROVIDER_AMBIGUOUS,
                ValueError("decode provider create response"),
            ) from exc
        raise temporary_problem(
            Code.PROVIDER_UNAVAILABLE,
            ValueError("decode provider response"),
        ) from exc
    if not isinstance(envelope, dict):
        if ambiguous:
            raise problem(
                Code.PROVIDER_AMBIGUOUS,
                ValueError("decode provider create response"),
            )
        raise temporary_problem(
            Code.PROVIDER_UNAVAILABLE,
            ValueError("decode provider response"),
        )
    return envelope


class _ProviderBodyTooLarge(Exception):
    pass


def _read_provider_body(response: httpx.Response) -> bytes:
    body = bytearray()
    try:
        for chunk in response.iter_bytes():
            body.extend(chunk)
            if len(body) > MAX_PROVIDER_BODY:
                raise _ProviderBodyTooLarge
    finally:
        response.close()
    return bytes(body)


def _provider_rejected(errors: object) -> Problem:
    code = 0
    if isinstance(errors, list) and errors:
        first = errors[0]
        if isinstance(first, dict):
            value = first.get("code")
            if isinstance(value, int):
                code = value
    return problem(
        Code.PROVIDER_REJECTED,
        ValueError(f"provider error code {code}"),
    )


def _request_error(exc: BaseException) -> BaseException:
    """Drop the transport URL and headers from a provider failure."""
    return RuntimeError(
        f"provider transport failure: {type(exc).__name__}"
    )


def _parse_retry_after(value: str, fallback: timedelta) -> timedelta:
    value = value.strip()
    if not value:
        return fallback
    try:
        seconds = int(value)
    except ValueError:
        pass
    else:
        if seconds >= 0:
            return timedelta(seconds=seconds)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return fallback
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    delay = when - datetime.now(UTC)
    return delay if delay > timedelta(0) else timedelta(0)


def _registration(item: dict[str, Any]) -> Registration:
    hostname = str(item.get("hostname") or "").lower().removesuffix(".")
    created = _parse_provider_time(item.get("created_at"))
    records: list[ValidationRecord] = []
    errors: list[ValidationError] = []
    ssl = item.get("ssl")
    ssl_status = ""
    method = ""
    min_tls = ""
    if isinstance(ssl, dict):
        ssl_status = str(ssl.get("status") or "")
        method = str(ssl.get("method") or "")
        settings = ssl.get("settings")
        if isinstance(settings, dict):
            min_tls = str(settings.get("min_tls_version") or "")
        for raw in _sequence(ssl.get("validation_records")):
            record = _validation_record(raw, force_txt=True)
            if record is not None:
                records.append(record)
        for raw in _sequence(ssl.get("validation_errors")):
            if isinstance(raw, dict):
                code = raw.get("code")
                errors.append(
                    ValidationError(
                        code=code if isinstance(code, int) else 0,
                        message=str(raw.get("message") or ""),
                    )
                )
    for raw in _sequence(item.get("verification_errors")):
        if isinstance(raw, str):
            errors.append(ValidationError(message=raw))
    ownership = _validation_record(
        item.get("ownership_verification"), default_type=True
    )
    return Registration(
        id=str(item.get("id") or ""),
        hostname=hostname,
        status=str(item.get("status") or ""),
        ssl_status=ssl_status,
        certificate_method=method,
        min_tls_version=min_tls,
        created_at=created,
        validation_records=tuple(records),
        ownership_verification=ownership,
        validation_errors=tuple(errors),
    )


def _validation_record(
    raw: object,
    *,
    force_txt: bool = False,
    default_type: bool = False,
) -> ValidationRecord | None:
    if not isinstance(raw, dict):
        return None
    record_type = str(raw.get("type") or "")
    name = str(raw.get("name") or "")
    value = str(raw.get("value") or "")
    if force_txt:
        txt_name = str(raw.get("txt_name") or "")
        txt_value = str(raw.get("txt_value") or "")
        if txt_name:
            name = txt_name
            value = txt_value
        elif record_type == "TXT":
            pass
        else:
            return None
        if not name and not value:
            return None
        record_type = "TXT"
    elif default_type and not record_type:
        record_type = "TXT"
    return ValidationRecord(
        type=record_type,
        name=name,
        value=value,
        status=str(raw.get("status") or ""),
    )


def _sequence(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _parse_provider_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# System DNS
# ---------------------------------------------------------------------------


class SystemDNS:
    """Resolve TXT claims and public route addresses through system DNS.

    ``nameservers`` overrides the servers read from ``resolv_conf``. A resolver
    that returns an authoritative negative answer raises :class:`DNSNotFound`;
    timeouts and server failures raise :class:`DNSTemporary`. The route verifier
    maps those outcomes to route and DNS problem codes.
    """

    def __init__(
        self,
        nameservers: Sequence[str] | None = None,
        *,
        timeout: timedelta = _DEFAULT_DNS_TIMEOUT,
        resolv_conf: str = "/etc/resolv.conf",
    ) -> None:
        self._nameservers = (
            tuple(nameservers)
            if nameservers is not None
            else _read_nameservers(resolv_conf)
        )
        self._timeout = timeout

    def lookup_txt(
        self, name: str, timeout: timedelta | None = None
    ) -> Sequence[str]:
        """Return the TXT values for ``name`` from a responsive server."""
        return self._lookup_records(name, 16, timeout)

    def lookup_cname(self, name: str, timeout: timedelta) -> str:
        """Return the target of an exact CNAME, if present."""
        return next(iter(self._lookup_records(name, 5, timeout)), "")

    def lookup_zone(self, name: str, timeout: timedelta) -> str:
        """Return the zone named by the enclosing SOA."""
        zones = self._lookup_records(name, 6, timeout)
        return max(zones, key=len, default="")

    def lookup_ns(self, zone: str, timeout: timedelta) -> Sequence[str]:
        return self._lookup_records(zone, 2, timeout)

    def _lookup_records(
        self, name: str, kind: int, timeout: timedelta | None
    ) -> Sequence[str]:
        limit = _seconds(timeout, self._timeout)
        if not self._nameservers:
            raise DNSTemporary("no system DNS resolver is configured")
        try:
            encoded_name = _encode_dns_name(name)
        except ValueError as exc:
            raise DNSNotFound(str(exc)) from exc
        ident = int.from_bytes(os.urandom(2), "big")
        message = (
            struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
            + encoded_name
            + struct.pack("!HH", kind, 1)
        )
        deadline = time.monotonic() + limit
        last: BaseException | None = None
        for server in self._nameservers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                return _dns_query(server, message, ident, name, kind, remaining)
            except DNSNotFound:
                raise
            except DNSTemporary as exc:
                last = exc
            except (OSError, _DNSFormat) as exc:
                last = exc
        raise DNSTemporary("system DNS lookup failed") from last

    def lookup_net_ip(
        self,
        network: str,
        host: str,
        timeout: timedelta | None = None,
    ) -> Sequence[str]:
        """Return deduplicated addresses for ``host``."""
        limit = _seconds(timeout, self._timeout)
        family = {
            "ip4": socket.AF_INET,
            "ip6": socket.AF_INET6,
        }.get(network, socket.AF_UNSPEC)
        try:
            infos = _bounded_call(
                limit,
                socket.getaddrinfo,
                host,
                0,
                family,
                socket.SOCK_STREAM,
            )
        except BaseException as exc:
            raise _dns_failure(exc) from exc
        addresses: list[str] = []
        for info in infos:
            address = info[4][0]
            if address not in addresses:
                addresses.append(address)
        return tuple(addresses)


def _read_nameservers(path: str) -> tuple[str, ...]:
    servers: list[str] = []
    try:
        with open(path, encoding="ascii", errors="ignore") as handle:
            for line in handle:
                parts = line.split("#", 1)[0].split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    if parts[1] not in servers:
                        servers.append(parts[1])
    except OSError:
        return ()
    return tuple(servers)


def _seconds(value: timedelta | None, fallback: timedelta) -> float:
    chosen = value if value is not None and value > timedelta(0) else fallback
    if chosen <= timedelta(0):
        chosen = _DEFAULT_DNS_TIMEOUT
    return chosen.total_seconds()


def _bounded_call(timeout: float, function: Callable[..., Any], *args: Any):
    outcome: dict[str, Any] = {}

    def run() -> None:
        try:
            outcome["value"] = function(*args)
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            outcome["error"] = exc

    worker = threading.Thread(target=run, name="easley-dns", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise DNSTemporary("DNS lookup timed out")
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("value")


def _dns_failure(exc: BaseException) -> DNSNotFound | DNSTemporary:
    if isinstance(exc, (DNSNotFound, DNSTemporary)):
        return exc
    if isinstance(exc, socket.gaierror):
        if exc.errno in (
            socket.EAI_NONAME,
            getattr(socket, "EAI_NODATA", -1),
        ):
            return DNSNotFound(str(exc))
        return DNSTemporary(str(exc))
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return DNSTemporary("DNS lookup timed out")
    return DNSTemporary(str(exc))


class _DNSFormat(Exception):
    pass


def _encode_dns_name(name: str) -> bytes:
    value = name.strip().rstrip(".")
    if not value or len(value) > 253:
        raise ValueError("DNS name is invalid")
    out = bytearray()
    for label in value.split("."):
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError("DNS label is invalid")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _dns_query(
    server: str, message: bytes, ident: int, name: str, kind: int, timeout: float
) -> Sequence[str]:
    deadline = time.monotonic() + timeout
    data = _dns_udp(server, message, timeout)
    if len(data) < 12:
        raise _DNSFormat("DNS response is truncated")
    flags = struct.unpack("!H", data[2:4])[0]
    if flags & 0x0200:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DNSTemporary("DNS lookup timed out")
        data = _dns_tcp(server, message, remaining)
    return _parse_dns_records(data, ident, name.rstrip(".").lower(), kind)


def _dns_udp(server: str, message: bytes, timeout: float) -> bytes:
    family = (
        socket.AF_INET6 if ":" in server.split("%", 1)[0] else socket.AF_INET
    )
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, 53))
        sock.send(message)
        return sock.recv(4096)


def _dns_tcp(server: str, message: bytes, timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    with socket.create_connection((server, 53), timeout=timeout) as sock:
        sock.sendall(struct.pack("!H", len(message)) + message)
        length_data = _recv_exact(sock, 2, deadline)
        length = struct.unpack("!H", length_data)[0]
        if length > _MAX_TXT_BODY:
            raise _DNSFormat("DNS response is too large")
        return _recv_exact(sock, length, deadline)


def _recv_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    out = bytearray()
    while len(out) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS lookup timed out")
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(out))
        if not chunk:
            raise _DNSFormat("DNS response ended early")
        out.extend(chunk)
    return bytes(out)


def _parse_dns_records(data: bytes, ident: int, name: str, kind: int) -> Sequence[str]:
    if len(data) < 12:
        raise _DNSFormat("DNS response is too short")
    response_id, flags, questions, answers, authorities, _ = struct.unpack(
        "!HHHHHH", data[:12]
    )
    if response_id != ident or not flags & 0x8000 or questions != 1:
        raise _DNSFormat("DNS response does not match the question")
    question, offset = _decode_dns_name(data, 12)
    if (
        question.lower() != name or offset + 4 > len(data)
        or struct.unpack_from("!HH", data, offset) != (kind, 1)
    ):
        raise _DNSFormat("DNS response does not match the question")
    offset += 4
    rcode = flags & 0x000F
    if rcode == 3 and kind != 6:
        raise DNSNotFound("DNS name does not exist")
    if rcode not in (0, 3):
        raise DNSTemporary(f"DNS server returned status {rcode}")
    count = answers + authorities if kind == 6 else answers
    if count > _MAX_TXT_RECORDS:
        raise _DNSFormat("DNS response has too many records")
    values: list[str] = []
    for _ in range(count):
        owner, offset = _decode_dns_name(data, offset)
        owner = owner.lower()
        if offset + 10 > len(data):
            raise _DNSFormat("DNS answer is truncated")
        record_type, record_class, _, length = struct.unpack(
            "!HHIH", data[offset : offset + 10]
        )
        offset += 10
        end = offset + length
        if end > len(data):
            raise _DNSFormat("DNS record is truncated")
        if record_type == kind and record_class == 1:
            if kind == 16:
                values.append(_decode_txt(data[offset:end]))
            elif kind == 6 and (name == owner or name.endswith("." + owner)):
                values.append(owner)
            elif kind in (2, 5) and owner == name:
                value, after = _decode_dns_name(data, offset)
                if after != end:
                    raise _DNSFormat("DNS answer name is malformed")
                values.append(value.lower())
        offset = end
    return tuple(values)


def _decode_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    next_offset: int | None = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise _DNSFormat("DNS name is truncated")
        length = data[offset]
        if length == 0:
            offset += 1
            if next_offset is None:
                next_offset = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise _DNSFormat("DNS pointer is truncated")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if next_offset is None:
                next_offset = offset + 2
            if pointer >= len(data) or jumps >= 16:
                raise _DNSFormat("DNS pointer is invalid")
            offset = pointer
            jumps += 1
            continue
        if length & 0xC0:
            raise _DNSFormat("DNS label length is invalid")
        end = offset + 1 + length
        if end > len(data):
            raise _DNSFormat("DNS label is truncated")
        labels.append(data[offset + 1 : end].decode("ascii", "replace"))
        offset = end
    return ".".join(labels), next_offset or offset


def _decode_txt(data: bytes) -> str:
    pieces: list[str] = []
    offset = 0
    while offset < len(data):
        length = data[offset]
        offset += 1
        end = offset + length
        if end > len(data):
            raise _DNSFormat("DNS TXT value is truncated")
        pieces.append(data[offset:end].decode("utf-8", "replace"))
        offset = end
    return "".join(pieces)


# ---------------------------------------------------------------------------
# Pinned public-route transport
# ---------------------------------------------------------------------------


class PinnedRouteTransport(httpx.BaseTransport):
    """HTTPS transport that dials only pre-validated numeric addresses.

    The route verifier resolves the hostname once and rejects non-public
    addresses before constructing this transport. TLS verification uses the
    original hostname, the request path and method are preserved, redirects are
    never followed and response headers and bodies are bounded by the caller.
    """

    def __init__(
        self,
        hostname: str,
        addresses: Sequence[str],
        *,
        timeout: float = 8.0,
    ) -> None:
        self._hostname = hostname.lower().rstrip(".")
        self._addresses = _numeric_addresses(addresses)
        self._timeout = timeout if timeout > 0 else 8.0
        self._context = _tls_context()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if (
            request.method != "GET"
            or request.url.scheme != "https"
            or (request.url.host or "").lower().rstrip(".")
            != self._hostname
            or (request.url.port or 443) != 443
        ):
            raise httpx.UnsupportedProtocol(
                "pinned route transport requires the exact HTTPS host"
            )
        deadline = time.monotonic() + self._timeout
        connection = _PinnedHTTPSConnection(
            self._hostname,
            443,
            self._addresses,
            self._timeout,
            deadline,
            self._context,
        )
        try:
            headers = {
                name: value
                for name, value in request.headers.items()
                if name.lower() not in ("host", "content-length", "accept-encoding")
            }
            headers["Accept-Encoding"] = "identity"
            connection.request(
                request.method, request.url.raw_path.decode("ascii"), headers=headers
            )
            # http.client detaches the socket for a response with Connection: close.
            sock = connection.sock
            response = connection.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            connection.close()
            raise httpx.ReadError("route probe request failed") from exc
        except BaseException:
            connection.close()
            raise
        stream = _PinnedResponseStream(connection, response, sock, deadline)
        try:
            header_bytes = sum(
                len(name) + len(value) for name, value in response.getheaders()
            )
            if header_bytes > _MAX_HEADER_BYTES:
                raise httpx.DecodingError(
                    "route response headers are too large"
                )
            encoding = (
                response.getheader("Content-Encoding", "") or ""
            ).strip()
            if encoding.lower() not in ("", "identity"):
                raise httpx.DecodingError("route response is compressed")
        except BaseException:
            stream.close()
            raise
        return httpx.Response(
            response.status,
            headers=response.getheaders(),
            stream=stream,
            request=request,
        )

    def close(self) -> None:
        """Nothing is pooled; each probe uses one connection."""


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Dial a pre-validated address while TLS verifies the original name."""

    def __init__(
        self,
        host: str,
        port: int,
        addresses: tuple[str, ...],
        timeout: float,
        deadline: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._addresses = addresses
        self._deadline = deadline

    def connect(self) -> None:
        last: OSError | None = None
        for address in self._addresses:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("route probe timed out")
            try:
                raw = socket.create_connection(
                    (address, self.port),
                    timeout=min(self.timeout or remaining, remaining),
                )
            except OSError as exc:
                last = exc
                continue
            try:
                self.sock = self._context.wrap_socket(
                    raw, server_hostname=self.host
                )
                return
            except OSError as exc:
                raw.close()
                last = exc
        raise last or OSError("pinned route host has no addresses")


class _PinnedResponseStream(httpx.SyncByteStream):
    """Read a bounded route response through the pinned connection."""

    def __init__(
        self,
        connection: _PinnedHTTPSConnection,
        response: http.client.HTTPResponse,
        sock: socket.socket | None,
        deadline: float,
    ) -> None:
        self._connection = connection
        self._response = response
        self._socket = sock
        self._deadline = deadline

    def __iter__(self) -> Iterator[bytes]:
        while not self._response.isclosed():
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise httpx.ReadTimeout("route probe timed out")
            sock = self._socket
            if sock is None:
                raise httpx.ReadError("route probe connection closed")
            sock.settimeout(remaining)
            try:
                chunk = self._response.read1(4096)
            except TimeoutError as exc:
                raise httpx.ReadTimeout("route probe timed out") from exc
            except OSError as exc:
                raise httpx.ReadError("route probe read failed") from exc
            if not chunk:
                return
            yield chunk

    def close(self) -> None:
        self._response.close()
        self._connection.close()


def _numeric_addresses(addresses: Sequence[str]) -> tuple[str, ...]:
    numeric: list[str] = []
    for value in addresses:
        try:
            numeric.append(str(ipaddress.ip_address(value)))
        except ValueError as exc:
            raise ValueError("route address is not numeric") from exc
    if not numeric:
        raise ValueError("route host has no addresses")
    return tuple(numeric)


def pinned_route_transport(
    hostname: str,
    addresses: Sequence[str],
    timeout: float = 8.0,
) -> httpx.BaseTransport:
    """Build the pinned transport used by an HTTPS route probe.

    Pass this function as ``transport_factory`` to
    :class:`~easley_core.domains.route.HttpRouteVerifier`.
    """
    return PinnedRouteTransport(hostname, addresses, timeout=timeout)


def _tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context
