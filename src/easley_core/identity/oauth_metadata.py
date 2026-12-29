"""Validated HTTPS client metadata documents.

A client identifier may be an HTTPS document URL. The resolver fetches it only
through an injected adapter, pins the request to validated public addresses and
accepts documents that describe a public client supporting the authorization
code flow. Unsupported or unsafe identifiers fail closed before any fetch.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol
from urllib.parse import urlparse

from easley_core.identity.credentials import utcnow

from .oauth_redirect import (
    MAX_REDIRECT_URIS,
    has_dot_segment,
    parse_redirect_uri,
    valid_url_text,
    validate_redirect_host,
    validate_url_authority,
)

MAX_URL_LEN = 2048
MAX_BODY_BYTES = 8 << 10
MAX_NAME_LEN = 200
CACHE_TTL = timedelta(minutes=5)
FETCH_TIMEOUT = 5.0
MAX_CACHE_ENTRIES = 256
MAX_CONCURRENT_FETCHES = 4


class ClientMetadataError(Exception):
    """A client metadata document could not be resolved."""


class ClientMetadataUnsafe(ClientMetadataError):
    """The client identifier or document fails validation."""


class ClientMetadataUnavailable(ClientMetadataError):
    """The document could not be fetched without judging the client."""


@dataclass(frozen=True)
class MetadataResponse:
    """One bounded HTTP response returned by a metadata fetch adapter."""

    status: int
    content_type: str
    body: bytes


class MetadataFetcher(Protocol):
    """Fetch one metadata URL from already validated, pinned addresses.

    The adapter must connect only to ``addresses``, use ``url``'s host for TLS
    verification and the Host header, and must not follow redirects.
    """

    def __call__(
        self, url: str, addresses: tuple[str, ...], timeout: float
    ) -> MetadataResponse: ...


@dataclass(frozen=True)
class ClientMetadata:
    """The validated public-client subset used for authorization."""

    client_id: str
    redirect_uris: tuple[str, ...]


@dataclass(frozen=True)
class _Cached:
    metadata: ClientMetadata
    expires: datetime


def metadata_client_url(client_id: str) -> str | None:
    """Return the canonical HTTPS document URL, or None for an opaque ID."""
    if not client_id or len(client_id) > MAX_URL_LEN or not valid_url_text(client_id):
        return None
    if any(character in client_id for character in "#?"):
        return None
    try:
        parsed = urlparse(client_id)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or not parsed.netloc or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.fragment:
        return None
    if not validate_url_authority(parsed.netloc):
        return None
    if not parsed.path or has_dot_segment(parsed.path):
        return None
    if not validate_redirect_host(parsed.hostname):
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    if parsed.geturl() != client_id:
        return None
    return client_id


def _is_json_media_type(content_type: str) -> bool:
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type == "application/json" or (
        media_type.startswith("application/") and media_type.endswith("+json")
    )


def _absent(value: object) -> bool:
    return value is None


def _string_list(value: object) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return value


def validate_client_metadata(url: str, document: object) -> ClientMetadata:
    """Apply the public-client rules to one decoded metadata document."""
    if not isinstance(document, Mapping):
        raise ClientMetadataUnsafe("client metadata is malformed")
    if document.get("client_id") != url:
        raise ClientMetadataUnsafe("client_id does not match its document URL")
    redirect_uris = _string_list(document.get("redirect_uris"))
    if redirect_uris is None or not 1 <= len(redirect_uris) <= MAX_REDIRECT_URIS:
        raise ClientMetadataUnsafe("redirect_uris is missing or too large")
    if not _absent(document.get("client_secret")) or not _absent(
        document.get("client_secret_expires_at")
    ):
        raise ClientMetadataUnsafe("client secrets are not supported")

    methods_value = document.get("token_endpoint_auth_methods_supported")
    preference = document.get("token_endpoint_auth_method")
    if preference is not None and not isinstance(preference, str):
        raise ClientMetadataUnsafe("client metadata is malformed")
    if methods_value is None:
        methods = [preference or "none"]
    else:
        methods = _string_list(methods_value)
        if methods is None:
            raise ClientMetadataUnsafe("client metadata is malformed")
        if preference and preference not in methods:
            raise ClientMetadataUnsafe(
                "preferred token endpoint auth method is not supported by the client"
            )
    for method in methods:
        if method in ("client_secret_basic", "client_secret_post", "client_secret_jwt"):
            raise ClientMetadataUnsafe("shared-secret authentication is not supported")
    if "none" not in methods:
        raise ClientMetadataUnsafe("token endpoint authentication must support none")

    grant_types_value = document.get("grant_types")
    if grant_types_value is not None:
        grant_types = _string_list(grant_types_value)
        if grant_types is None:
            raise ClientMetadataUnsafe("client metadata is malformed")
        if grant_types and "authorization_code" not in grant_types:
            raise ClientMetadataUnsafe("grant_types must include authorization_code")
    response_types_value = document.get("response_types")
    if response_types_value is not None:
        response_types = _string_list(response_types_value)
        if response_types is None:
            raise ClientMetadataUnsafe("client metadata is malformed")
        if response_types and "code" not in response_types:
            raise ClientMetadataUnsafe("response_types must include code")

    for redirect_uri in redirect_uris:
        if parse_redirect_uri(redirect_uri) is None:
            raise ClientMetadataUnsafe("invalid redirect_uri")

    client_name = document.get("client_name")
    if (
        not isinstance(client_name, str)
        or not 1 <= len(client_name) <= MAX_NAME_LEN
        or not client_name.strip()
        or any(
            ord(character) < 0x20 or ord(character) == 0x7F for character in client_name
        )
    ):
        raise ClientMetadataUnsafe("client_name is required or invalid")
    return ClientMetadata(url, tuple(redirect_uris))


_NON_PUBLIC_V4 = tuple(
    ipaddress.ip_network(prefix)
    for prefix in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.175.48.0/24",
        "240.0.0.0/4",
    )
)
_NON_PUBLIC_V6 = tuple(
    ipaddress.ip_network(prefix)
    for prefix in (
        "::/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "5f00::/16",
        "fec0::/10",
    )
)


def is_public_address(raw: str) -> bool:
    """Reject mapped, loopback, private, link-local, multicast and reserved addresses."""
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return False
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
        or not address.is_global
    ):
        return False
    prefixes = _NON_PUBLIC_V4 if address.version == 4 else _NON_PUBLIC_V6
    return not any(address in prefix for prefix in prefixes)


def _default_lookup(host: str) -> Sequence[str]:
    infos = socket.getaddrinfo(
        host, 443, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
    )
    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    return addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Dial one pre-validated IP while verifying the original host's TLS name."""

    def __init__(
        self,
        host: str,
        port: int,
        addresses: tuple[str, ...],
        timeout: float,
        context: ssl.SSLContext,
        deadline: float,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._addresses = addresses
        self._deadline = deadline

    def connect(self) -> None:
        last_error: OSError | None = None
        for address in self._addresses:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("client metadata fetch timed out")
            try:
                raw = socket.create_connection(
                    (address, self.port),
                    timeout=min(self.timeout or remaining, remaining),
                )
            except OSError as error:
                last_error = error
                continue
            try:
                self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
                return
            except OSError as error:
                raw.close()
                last_error = error
        raise last_error or OSError("client metadata host has no addresses")


class PinnedHTTPSFetcher:
    """Fetch metadata over HTTPS from validated numeric addresses only.

    Connections use the document host for TLS SNI and certificate verification
    and for the Host header. Redirects are never followed, system proxies are
    not consulted, response bodies are bounded and the whole exchange shares
    one deadline.
    """

    def __init__(self, *, context: ssl.SSLContext | None = None) -> None:
        self._context = context or ssl.create_default_context()

    def __call__(
        self, url: str, addresses: tuple[str, ...], timeout: float
    ) -> MetadataResponse:
        parsed = urlparse(url)
        host = parsed.hostname
        if parsed.scheme.lower() != "https" or not host:
            raise ClientMetadataUnsafe("client metadata URL is not HTTPS")
        port = parsed.port or 443
        numeric: list[str] = []
        for address in addresses:
            try:
                numeric.append(str(ipaddress.ip_address(address)))
            except ValueError as error:
                raise ClientMetadataUnsafe(
                    "client metadata address is not numeric"
                ) from error
        if not numeric:
            raise ClientMetadataUnsafe("client metadata host has no addresses")
        deadline = time.monotonic() + timeout
        host_header = f"[{host}]" if ":" in host else host
        if port != 443:
            host_header = f"{host_header}:{port}"
        connection = _PinnedHTTPSConnection(
            host=host,
            port=port,
            addresses=tuple(numeric),
            timeout=timeout,
            context=self._context,
            deadline=deadline,
        )
        try:
            connection.request(
                "GET",
                parsed.path or "/",
                headers={
                    "Accept": "application/json",
                    "Connection": "close",
                    "Host": host_header,
                },
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0 or connection.sock is None:
                raise TimeoutError("client metadata fetch timed out")
            connection.sock.settimeout(remaining)
            response = connection.getresponse()
            header_bytes = sum(
                len(name) + len(value) for name, value in response.getheaders()
            )
            if header_bytes > 32 << 10:
                raise ClientMetadataUnsafe("client metadata headers are too large")
            content_type = response.getheader("Content-Type", "")
            encoding = (
                (response.getheader("Content-Encoding", "") or "").strip().lower()
            )
            if encoding not in ("", "identity"):
                raise ClientMetadataUnsafe("client metadata is compressed")
            body = bytearray()
            while len(body) <= MAX_BODY_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("client metadata fetch timed out")
                if connection.sock is not None:
                    connection.sock.settimeout(remaining)
                chunk = response.read1(min(4096, MAX_BODY_BYTES + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
            return MetadataResponse(response.status, content_type, bytes(body))
        finally:
            connection.close()


def default_client_metadata_resolver(**kwargs) -> ClientMetadataResolver:
    """Return a resolver that fetches over pinned HTTPS by default."""
    return ClientMetadataResolver(PinnedHTTPSFetcher(), **kwargs)


class ClientMetadataResolver:
    """Fetch, cache and validate HTTPS client metadata documents."""

    def __init__(
        self,
        fetch: MetadataFetcher | None = None,
        *,
        lookup: Callable[[str], Sequence[str]] | None = None,
        now: Callable[[], datetime] = utcnow,
        ttl: timedelta = CACHE_TTL,
        max_cache: int = MAX_CACHE_ENTRIES,
        max_fetches: int = MAX_CONCURRENT_FETCHES,
        timeout: float = FETCH_TIMEOUT,
    ) -> None:
        self._fetch = fetch
        self._lookup = lookup or _default_lookup
        self._now = now
        self._ttl = ttl
        self._max_cache = max_cache
        self._timeout = timeout
        self._lock = threading.Lock()
        self._cache: dict[str, _Cached] = {}
        self._semaphore = threading.BoundedSemaphore(max(1, max_fetches))

    def resolve(self, client_id: str) -> ClientMetadata:
        """Resolve one metadata client, or raise a fail-closed error."""
        url = metadata_client_url(client_id)
        if url is None:
            raise ClientMetadataUnsafe("client identifier is not an HTTPS document URL")
        cached = self._cached(url)
        if cached is not None:
            return cached
        addresses = self._validated_addresses(url)
        if self._fetch is None:
            raise ClientMetadataUnavailable("client metadata fetcher is unavailable")
        if not self._semaphore.acquire(timeout=self._timeout):
            raise ClientMetadataUnavailable("client metadata fetch timed out")
        try:
            try:
                response = self._fetch(url, addresses, self._timeout)
            except ClientMetadataError:
                raise
            except Exception as error:
                raise ClientMetadataUnavailable(
                    "client metadata fetch failed"
                ) from error
        finally:
            self._semaphore.release()
        if response.status != 200:
            raise ClientMetadataUnsafe(f"client metadata status {response.status}")
        if not _is_json_media_type(response.content_type):
            raise ClientMetadataUnsafe("client metadata is not JSON")
        if len(response.body) > MAX_BODY_BYTES:
            raise ClientMetadataUnsafe("client metadata is too large")
        try:
            document = json.loads(response.body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ClientMetadataUnsafe("client metadata is malformed") from error
        metadata = validate_client_metadata(url, document)
        self._store(url, metadata)
        return metadata

    def _cached(self, url: str) -> ClientMetadata | None:
        with self._lock:
            entry = self._cache.get(url)
        if entry is None or entry.expires <= self._now():
            return None
        return entry.metadata

    def _store(self, url: str, metadata: ClientMetadata) -> None:
        now = self._now()
        with self._lock:
            if len(self._cache) >= self._max_cache:
                expired = [
                    key for key, entry in self._cache.items() if entry.expires <= now
                ]
                for key in expired:
                    del self._cache[key]
                while len(self._cache) >= self._max_cache:
                    self._cache.pop(next(iter(self._cache)))
            self._cache[url] = _Cached(metadata, now + self._ttl)

    def _validated_addresses(self, url: str) -> tuple[str, ...]:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            raw_addresses: Sequence[str] = (host,)
        else:
            try:
                raw_addresses = self._lookup(host)
            except OSError as error:
                raise ClientMetadataUnavailable(
                    "client metadata host lookup failed"
                ) from error
        addresses: list[str] = []
        for raw in raw_addresses:
            if not is_public_address(raw):
                raise ClientMetadataUnsafe("client metadata host is not public")
            addresses.append(str(ipaddress.ip_address(raw)))
        if not addresses:
            raise ClientMetadataUnsafe("client metadata host has no addresses")
        return tuple(dict.fromkeys(addresses))
