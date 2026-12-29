"""Bounded HTTPS route checks for connected custom hostnames.

The verifier resolves once, rejects non-public addresses and requires the exact
per-attempt proof. The HTTPS transport is injected as a ready transport or as a
factory that receives the validated address set. This module never performs
network I/O on its own and fails closed when neither transport form or a
resolver is supplied.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol, runtime_checkable
from urllib.parse import urlencode

import httpx

from .dnsproof import DNSNotFound, DNSResolver, DNSTemporary
from .errors import Code, problem, temporary_problem
from .hostname import normalize_hostname

__all__ = [
    "DEFAULT_PROBE_TIMEOUT",
    "MAX_PROBE_BODY",
    "MAX_PROBE_LIFETIME",
    "PROBE_PATH",
    "PROBE_USER_AGENT",
    "PROBE_VERSION",
    "HttpRouteVerifier",
    "RouteEvidence",
    "RouteExpectation",
    "RouteProof",
    "RouteTransportFactory",
    "RouteVerifier",
    "check_proof",
    "is_public_address",
    "proof_for",
    "public_addresses",
]

PROBE_PATH = "/__easley/domain-check"
PROBE_USER_AGENT = "Easley-Domain-Check/1"
PROBE_VERSION = 1
MAX_PROBE_BODY = 16 << 10
DEFAULT_PROBE_TIMEOUT = timedelta(seconds=8)
MAX_PROBE_LIFETIME = timedelta(minutes=5)

# Build a transport pinned to one hostname and its validated addresses.
RouteTransportFactory = Callable[
    [str, Sequence[str], float], httpx.BaseTransport
]


@dataclass(frozen=True, slots=True)
class RouteExpectation:
    """Short-lived, binding-bound proof issued for one route check."""

    hostname: str
    app_id: str
    binding_generation: int
    nonce: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RouteProof:
    """The deterministic JSON body served at :data:`PROBE_PATH`."""

    version: int
    hostname: str
    app_id: str
    binding_generation: int
    nonce: str

    def as_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "hostname": self.hostname,
            "app_id": self.app_id,
            "binding_generation": self.binding_generation,
            "nonce": self.nonce,
        }


@dataclass(frozen=True, slots=True)
class RouteEvidence:
    """A successful probe and the pinned public addresses."""

    hostname: str
    app_id: str
    binding_generation: int
    observed_at: datetime
    expires_at: datetime
    addresses: tuple[str, ...]


def proof_for(
    hostname: str, app_id: str, generation: int, nonce: str
) -> RouteProof:
    """Build the exact deterministic response body."""
    return RouteProof(
        version=PROBE_VERSION,
        hostname=hostname,
        app_id=app_id,
        binding_generation=generation,
        nonce=nonce,
    )


@runtime_checkable
class RouteVerifier(Protocol):
    """Check that one expectation reaches this installation with a proof."""

    def verify(self, expectation: RouteExpectation) -> RouteEvidence: ...


@dataclass(slots=True)
class HttpRouteVerifier:
    """Resolve once, then probe HTTPS through an injected transport.

    ``transport`` is a ready transport, usually a socket-free fake in tests.
    ``transport_factory`` builds a per-probe transport from the normalized
    hostname, the validated public addresses and the timeout in seconds; the
    production factory pins those addresses while TLS verifies the exact
    hostname. When both are ``None`` or no resolver is configured, the verifier
    fails closed with a temporary route error instead of reaching the network.
    """

    resolver: DNSResolver | None
    now: Callable[[], datetime]
    transport: httpx.BaseTransport | None = None
    timeout: timedelta = DEFAULT_PROBE_TIMEOUT
    transport_factory: RouteTransportFactory | None = None

    def verify(self, expectation: RouteExpectation) -> RouteEvidence:
        now = self.now()
        host = normalize_hostname(expectation.hostname)
        if not expectation.app_id or expectation.binding_generation <= 0:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("route proof requires an app and binding generation"),
            )
        if not expectation.nonce or len(expectation.nonce) > 128:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("route proof requires a nonce"),
            )
        if (
            expectation.expires_at <= now
            or expectation.expires_at > now + MAX_PROBE_LIFETIME
        ):
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("route proof is expired or not short-lived"),
            )
        if self.resolver is None or (
            self.transport is None and self.transport_factory is None
        ):
            raise temporary_problem(Code.ROUTE_UNAVAILABLE)
        try:
            resolved = self.resolver.lookup_net_ip("ip", host, self.timeout)
        except (DNSNotFound, DNSTemporary) as exc:
            if isinstance(exc, DNSNotFound):
                raise problem(Code.ROUTE_MISSING, exc) from exc
            raise temporary_problem(Code.DNS_UNAVAILABLE, exc) from exc
        except OSError as exc:
            raise temporary_problem(Code.DNS_UNAVAILABLE, exc) from exc
        addresses = public_addresses(resolved)
        transport = self.transport
        if transport is None:
            assert self.transport_factory is not None
            transport = self.transport_factory(
                host, addresses, self.timeout.total_seconds()
            )
        endpoint = (
            f"https://{host}{PROBE_PATH}?"
            + urlencode({"nonce": expectation.nonce})
        )
        try:
            with httpx.Client(
                transport=transport,
                timeout=self.timeout.total_seconds(),
                follow_redirects=False,
                trust_env=False,
            ) as client:
                with client.stream(
                    "GET",
                    endpoint,
                    headers={
                        "Accept": "application/json",
                        "User-Agent": PROBE_USER_AGENT,
                        "Connection": "close",
                    },
                ) as response:
                    if 300 <= response.status_code < 400:
                        raise problem(Code.ROUTE_REDIRECTED)
                    if response.status_code != 200:
                        if (
                            response.status_code == 429
                            or response.status_code >= 500
                        ):
                            raise temporary_problem(Code.ROUTE_UNAVAILABLE)
                        raise problem(Code.ROUTE_MISMATCH)
                    content_type = response.headers.get(
                        "Content-Type", ""
                    ).split(";", 1)[0]
                    if content_type.strip().lower() != "application/json":
                        raise problem(Code.ROUTE_MISMATCH)
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        body.extend(chunk)
                        if len(body) > MAX_PROBE_BODY:
                            raise problem(Code.ROUTE_MISMATCH)
        except httpx.HTTPError as exc:
            raise temporary_problem(Code.ROUTE_UNAVAILABLE, exc) from exc
        try:
            decoded = json.loads(body)
            proof = RouteProof(
                version=int(decoded["version"]),
                hostname=str(decoded["hostname"]),
                app_id=str(decoded["app_id"]),
                binding_generation=int(decoded["binding_generation"]),
                nonce=str(decoded["nonce"]),
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise problem(Code.ROUTE_MISMATCH, exc) from exc
        check_proof(proof, expectation, host, now)
        return RouteEvidence(
            hostname=host,
            app_id=expectation.app_id,
            binding_generation=expectation.binding_generation,
            observed_at=now,
            expires_at=expectation.expires_at,
            addresses=addresses,
        )


def check_proof(
    proof: RouteProof,
    expectation: RouteExpectation,
    host: str,
    now: datetime,
) -> None:
    if (
        proof.version != PROBE_VERSION
        or proof.hostname != host
        or proof.app_id != expectation.app_id
        or proof.binding_generation != expectation.binding_generation
    ):
        raise problem(Code.ROUTE_MISMATCH)
    if not hmac.compare_digest(proof.nonce, expectation.nonce):
        raise problem(Code.ROUTE_MISMATCH)
    if now >= expectation.expires_at:
        raise problem(Code.ROUTE_MISMATCH)


_NON_PUBLIC_NETWORKS = tuple(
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


def public_addresses(addresses: Sequence[str]) -> tuple[str, ...]:
    """Reject the whole answer when any address is non-public.

    Mixing a permitted address with an internal one cannot defeat this check.
    """
    if not addresses:
        raise problem(Code.ROUTE_MISSING)
    out: list[str] = []
    seen: set[str] = set()
    for value in addresses:
        if not is_public_address(value):
            raise problem(Code.ROUTE_UNSAFE_ADDRESS)
        if value not in seen:
            seen.add(value)
            out.append(value)
    return tuple(out)


def is_public_address(
    value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Reject mapped, loopback, private, link-local and reserved addresses."""
    try:
        address = (
            ipaddress.ip_address(value) if isinstance(value, str) else value
        )
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return False
    if (
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        return False
    return not any(
        address.version == network.version and address in network
        for network in _NON_PUBLIC_NETWORKS
    )
