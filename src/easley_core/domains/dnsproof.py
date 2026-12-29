"""Workspace-bound public TXT ownership proofs.

The claim value is public record data, not a credential. Verification accepts
an injected DNS adapter so tests and operators never depend on the process
resolver implicitly.
"""

from __future__ import annotations

import base64
import socket
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol, runtime_checkable

from .errors import Code, Problem, problem, temporary_problem
from .hostname import claim_record_name, normalize_hostname

__all__ = [
    "DNSNotFound",
    "DNSResolver",
    "DNSTemporary",
    "OWNERSHIP_CLAIM_PREFIX",
    "OwnershipClaim",
    "OwnershipEvidence",
    "OwnershipVerifier",
    "new_ownership_claim",
]

OWNERSHIP_CLAIM_PREFIX = "easley-domain-verification="
"""Makes the public TXT value recognizable without making it a credential."""

_CLAIM_BYTES = 32
_DEFAULT_TIMEOUT = timedelta(seconds=5)


class DNSNotFound(Exception):
    """The resolver returned an authoritative negative answer."""


class DNSTemporary(Exception):
    """The resolver failed in a way that does not disprove the record."""


@runtime_checkable
class DNSResolver(Protocol):
    """Resolve the two record types ownership and route checks need.

    Implementations bound their own lookups; :class:`OwnershipVerifier` passes
    the intended timeout for adapters that accept one.
    """

    def lookup_txt(
        self, name: str, timeout: timedelta | None = None
    ) -> Sequence[str]: ...

    def lookup_net_ip(
        self, network: str, host: str, timeout: timedelta | None = None
    ) -> Sequence[str]: ...


def new_ownership_claim(random_bytes: bytes | None = None) -> str:
    """Return a 256-bit public claim value for one workspace hostname set.

    ``random_bytes`` supplies exactly 32 bytes when provided; otherwise the
    operating system's CSPRNG is used. This function has no persistence.
    """
    if random_bytes is None:
        raw = secrets.token_bytes(_CLAIM_BYTES)
    else:
        if len(random_bytes) != _CLAIM_BYTES:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("ownership claim needs 32 random bytes"),
            )
        raw = random_bytes
    encoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    return OWNERSHIP_CLAIM_PREFIX + encoded


@dataclass(frozen=True, slots=True)
class OwnershipClaim:
    """The expected public proof and its stored expiry.

    ``expires_at`` of ``None`` skips the local draft deadline. Verified
    connections keep checking the public record while it must remain in DNS.
    """

    value: str
    expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class OwnershipEvidence:
    """A fresh successful DNS observation."""

    hostname: str
    record_name: str
    observed_at: datetime


@dataclass(slots=True)
class OwnershipVerifier:
    """Read and check one workspace-bound TXT proof."""

    resolver: DNSResolver
    now: Callable[[], datetime] | datetime | None = None
    timeout: timedelta = _DEFAULT_TIMEOUT

    def verify(
        self, hostname: str, claim: OwnershipClaim
    ) -> OwnershipEvidence:
        """Check the fresh TXT proof for ``hostname``."""
        host = normalize_hostname(hostname)
        if not claim.value.startswith(OWNERSHIP_CLAIM_PREFIX):
            raise problem(Code.CLAIM_MISSING)
        observed_at = _now(self.now)
        if claim.expires_at is not None and observed_at >= claim.expires_at:
            raise problem(Code.CLAIM_EXPIRED)
        name = claim_record_name(host)
        try:
            values = self.resolver.lookup_txt(name, self.timeout)
        except BaseException as exc:  # noqa: BLE001 - classified below
            raise _dns_problem(exc) from exc
        if any(value.strip() == claim.value for value in values):
            return OwnershipEvidence(
                hostname=host, record_name=name, observed_at=observed_at
            )
        raise problem(Code.CLAIM_MISSING)


def _now(clock: Callable[[], datetime] | datetime | None) -> datetime:
    if callable(clock):
        return clock()
    if isinstance(clock, datetime):
        return clock
    return datetime.now(UTC)


def _dns_problem(exc: BaseException) -> Problem:
    if isinstance(exc, DNSNotFound):
        return problem(Code.CLAIM_MISSING, exc)
    if isinstance(exc, DNSTemporary):
        return temporary_problem(Code.DNS_UNAVAILABLE, exc)
    if isinstance(exc, socket.gaierror):
        if exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -1)):
            return problem(Code.CLAIM_MISSING, exc)
        return temporary_problem(Code.DNS_UNAVAILABLE, exc)
    if isinstance(exc, TimeoutError):
        return temporary_problem(Code.DNS_UNAVAILABLE, exc)
    return temporary_problem(Code.DNS_UNAVAILABLE, exc)
