"""Normalize customer hostnames and derive claim and DNS instructions.

The policy rejects names this installation reserves, including their
subdomains. Normalization returns the canonical lowercase ASCII form that the
store persists.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from publicsuffixlist import PublicSuffixList

from .errors import Code, Problem, problem

__all__ = [
    "CLAIM_LABEL",
    "WWW_LABEL",
    "HostnamePolicy",
    "claim_record_name",
    "is_root_hostname",
    "is_www_of",
    "normalize_dns_name",
    "normalize_hostname",
    "relative_dns_name",
    "root_domain",
    "www_hostname",
]

CLAIM_LABEL = "_easley"
"""DNS label that carries the workspace ownership proof."""

WWW_LABEL = "www"
"""The only root-domain redirect label accepted in this release."""

SPECIAL_USE_SUFFIXES = (
    "localhost",
    "local",
    "internal",
    "invalid",
    "test",
    "example",
    "home.arpa",
    "onion",
)

_PUBLIC_SUFFIXES = PublicSuffixList()


@dataclass(slots=True)
class HostnamePolicy:
    """Normalize customer hostnames and reject installation-reserved names."""

    reserved: tuple[str, ...] = ()

    def __init__(self, reserved: list[str] | tuple[str, ...] = ()) -> None:
        normalized: list[str] = []
        for raw in reserved:
            try:
                normalized.append(normalize_dns_name(raw))
            except Problem as exc:
                raise problem(
                    Code.REQUEST_INVALID,
                    ValueError("reserved hostname is invalid"),
                ) from exc
        self.reserved = tuple(normalized)

    def normalize(self, raw: str) -> str:
        """Return the canonical hostname or raise :class:`Problem`."""
        host = normalize_hostname(raw)
        for reserved in self.reserved:
            if host == reserved or host.endswith("." + reserved):
                raise problem(Code.HOSTNAME_RESERVED)
        return host


def normalize_hostname(raw: str) -> str:
    """Return the canonical ASCII form of a customer hostname.

    Rejects URL syntax, IP literals, single labels, public suffixes, special-use
    suffixes and names with invalid DNS labels.
    """
    value = raw.strip()
    if not value or len(value) > 1024:
        raise problem(Code.HOSTNAME_INVALID)
    if "://" in value or any(char in value for char in "/\\?#@"):
        raise problem(Code.HOSTNAME_IS_URL)
    if any(char in value for char in " \t\r\n%[]:"):
        raise problem(Code.HOSTNAME_INVALID)
    if _is_ip(value):
        raise problem(Code.HOSTNAME_IS_IP)
    host = value.removesuffix(".")
    if not host or host.endswith("."):
        raise problem(Code.HOSTNAME_INVALID)
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise problem(Code.HOSTNAME_INVALID, exc) from exc
    host = normalize_dns_name(ascii_host)
    if _is_ip(host):
        raise problem(Code.HOSTNAME_IS_IP)
    if "." not in host:
        raise problem(Code.HOSTNAME_NOT_REGISTRABLE)
    for suffix in SPECIAL_USE_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            raise problem(Code.HOSTNAME_UNSUPPORTED)
    public_suffix = _PUBLIC_SUFFIXES.publicsuffix(host)
    if not public_suffix or public_suffix == host:
        raise problem(Code.HOSTNAME_NOT_REGISTRABLE)
    if not _PUBLIC_SUFFIXES.privatesuffix(host):
        raise problem(Code.HOSTNAME_NOT_REGISTRABLE)
    return host


def normalize_dns_name(raw: str) -> str:
    """Lowercase and validate a bare DNS name.

    Non-public names are accepted because reserved-host configuration may use
    them.
    """
    host = raw.strip().removesuffix(".").lower()
    if not host or len(host) > 253:
        raise problem(Code.HOSTNAME_INVALID)
    for label in host.split("."):
        if not _valid_host_label(label):
            raise problem(Code.HOSTNAME_INVALID)
    return host


def _valid_host_label(label: str) -> bool:
    if not label or len(label) > 63 or label[0] == "-" or label[-1] == "-":
        return False
    return all(
        ("a" <= char <= "z") or ("0" <= char <= "9") or char == "-"
        for char in label
    )


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def root_domain(host: str) -> str:
    """Return the registrable domain for ``host``, such as ``example.com``."""
    root = _PUBLIC_SUFFIXES.privatesuffix(host)
    if not root:
        raise problem(Code.HOSTNAME_NOT_REGISTRABLE)
    return root


def is_root_hostname(host: str) -> bool:
    try:
        return root_domain(host) == host
    except Problem:
        return False


def www_hostname(root: str) -> str:
    return f"{WWW_LABEL}.{root}"


def is_www_of(host: str, root: str) -> bool:
    return host == www_hostname(root)


def claim_record_name(hostname: str) -> str:
    """Return the public TXT record name for a hostname proof."""
    return f"{CLAIM_LABEL}.{hostname}"


def relative_dns_name(hostname: str) -> str:
    """Return the name a DNS editor usually expects.

    A root domain uses ``@``; a subdomain drops its registrable domain suffix.
    """
    try:
        root = root_domain(hostname)
    except Problem:
        return "@"
    if hostname == root:
        return "@"
    return hostname.removesuffix("." + root)
