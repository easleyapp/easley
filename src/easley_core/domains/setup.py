"""Inspect DNS for app-first setup without requesting the customer's website."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from .dnsproof import DNSNotFound, DNSTemporary
from .errors import Problem
from .hostname import normalize_dns_name, root_domain

SETUP_PROVIDERS = ("cloudflare", "godaddy", "porkbun", "other", "unsure")
_NAMESERVERS = {
    "ns.cloudflare.com": "cloudflare",
    "domaincontrol.com": "godaddy",
    "ns.porkbun.com": "porkbun",
}
_TIMEOUT = timedelta(seconds=1.5)


class SetupDNS(Protocol):
    def lookup_zone(self, name: str, timeout: timedelta) -> str: ...
    def lookup_ns(self, zone: str, timeout: timedelta) -> Sequence[str]: ...
    def lookup_cname(self, name: str, timeout: timedelta) -> str: ...
    def lookup_net_ip(self, network: str, name: str, timeout: timedelta) -> Sequence[str]: ...


@dataclass(frozen=True, slots=True)
class DNSInspection:
    hostname: str
    zone: str
    provider: str = "unsure"
    routing_state: str = "unknown"
    previous_cname: str = ""

    @property
    def needs_subdomain(self) -> bool:
        return self.provider == "godaddy" and self.zone == self.hostname


def inspect_dns(hostname: str, dns: SetupDNS | None) -> DNSInspection:
    """Detect a DNS host and report only records at the requested address."""
    zone = root_domain(hostname)
    if dns is None:
        return DNSInspection(hostname, zone)
    provider = "unsure"
    try:
        found_zone = dns.lookup_zone(hostname, _TIMEOUT)
        if found_zone:
            found_zone = normalize_dns_name(found_zone)
        if found_zone == zone or found_zone.endswith("." + zone):
            if hostname == found_zone or hostname.endswith("." + found_zone):
                zone = found_zone
        servers = dns.lookup_ns(zone, _TIMEOUT)
        providers = {
            next(
                (provider for suffix, provider in _NAMESERVERS.items()
                 if server == suffix or server.endswith("." + suffix)),
                "other",
            )
            for server in servers
        }
        if len(providers) == 1:
            provider = providers.pop()
    except (DNSNotFound, DNSTemporary, Problem):
        pass

    try:
        target = dns.lookup_cname(hostname, _TIMEOUT)
        if target:
            return DNSInspection(hostname, zone, provider, "in_use", normalize_dns_name(target))
        addresses = dns.lookup_net_ip("ip", hostname + ".", _TIMEOUT)
        state = "in_use" if addresses else "empty"
    except DNSNotFound:
        state = "empty"
    except (DNSTemporary, Problem):
        state = "unknown"
    return DNSInspection(hostname, zone, provider, state)
