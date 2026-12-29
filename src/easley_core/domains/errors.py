"""Typed custom-domain failures with safe public messages.

A :class:`Problem` carries a public :class:`Code`; the internal cause remains
available for operator logs. Transport adapters render :func:`public_message`
or their own copy and never inspect provider responses.
"""

from __future__ import annotations

from datetime import timedelta
from enum import StrEnum

__all__ = [
    "PUBLIC_MESSAGES",
    "Code",
    "Problem",
    "code_of",
    "is_code",
    "problem",
    "public_message",
    "temporary",
    "temporary_problem",
]


class Code(StrEnum):
    """Stable public domain error codes."""

    HOSTNAME_INVALID = "domain_hostname_invalid"
    HOSTNAME_RESERVED = "domain_hostname_reserved"
    HOSTNAME_UNSUPPORTED = "domain_hostname_unsupported"
    HOSTNAME_NOT_REGISTRABLE = "domain_hostname_not_registrable"
    HOSTNAME_IS_IP = "domain_hostname_is_ip"
    HOSTNAME_IS_URL = "domain_hostname_is_url"
    CLAIM_MISSING = "domain_claim_missing"
    CLAIM_EXPIRED = "domain_claim_expired"
    DNS_UNAVAILABLE = "domain_dns_unavailable"
    PROVIDER_UNAVAILABLE = "domain_provider_unavailable"
    PROVIDER_RATE_LIMITED = "domain_provider_rate_limited"
    PROVIDER_REJECTED = "domain_provider_rejected"
    PROVIDER_CONFLICT = "domain_provider_conflict"
    PROVIDER_NOT_FOUND = "domain_provider_not_found"
    PROVIDER_AMBIGUOUS = "domain_provider_ambiguous"
    ROUTE_MISSING = "domain_route_missing"
    ROUTE_MISMATCH = "domain_route_mismatch"
    ROUTE_UNSAFE_ADDRESS = "domain_route_unsafe_address"
    ROUTE_UNAVAILABLE = "domain_route_unavailable"
    ROUTE_REDIRECTED = "domain_route_redirected"
    REQUEST_INVALID = "domain_request_invalid"
    EVIDENCE_UNAVAILABLE = "domain_evidence_unavailable"
    DOMAIN_NOT_FOUND = "domain_not_found"
    DOMAIN_FORBIDDEN = "domain_forbidden"
    DOMAIN_CONFLICT = "domain_conflict"
    HOSTNAME_IN_WORKSPACE = "domain_hostname_in_workspace"
    HOSTNAME_TAKEN = "domain_hostname_taken"
    HTTPS_REQUIRED = "domain_https_required"
    DOMAIN_LIMIT_REACHED = "domain_limit_reached"
    DOMAIN_STALE = "domain_stale"
    DOMAIN_BUSY = "domain_busy"
    DOMAIN_NOT_VERIFIED = "domain_not_verified"
    APP_UNAVAILABLE = "domain_app_unavailable"
    HOSTING_DISABLED = "domain_hosting_disabled"
    INTERNAL = "domain_internal"


class Problem(Exception):
    """A typed domain failure.

    Temporary failures preserve existing evidence; confirmed failures can close
    a route.
    """

    def __init__(
        self,
        code: Code,
        *,
        temporary: bool = False,
        retry_after: timedelta = timedelta(0),
        cause: BaseException | None = None,
    ) -> None:
        self.code = code
        self.temporary = temporary
        self.retry_after = retry_after
        self.cause = cause
        super().__init__(str(self))

    def __str__(self) -> str:
        if self.cause is None:
            return f"domains: {self.code.value}"
        return f"domains: {self.code.value}: {self.cause}"


PUBLIC_MESSAGES: dict[Code, str] = {
    Code.HOSTNAME_INVALID: (
        "Enter a hostname such as example.com, without a path, port or "
        "credentials."
    ),
    Code.HOSTNAME_RESERVED: (
        "That hostname is reserved by Easley. Choose a different domain or "
        "subdomain."
    ),
    Code.HOSTNAME_UNSUPPORTED: (
        "That hostname uses a reserved or unsupported DNS suffix."
    ),
    Code.HOSTNAME_NOT_REGISTRABLE: (
        "Enter a complete domain name, such as example.com."
    ),
    Code.HOSTNAME_IS_IP: "Enter a domain name, not an IP address.",
    Code.HOSTNAME_IS_URL: (
        "Enter only the hostname, without https://, a path or a port."
    ),
    Code.CLAIM_MISSING: (
        "Easley could not find the ownership TXT record yet. Keep it in place "
        "and check again."
    ),
    Code.CLAIM_EXPIRED: (
        "This ownership claim expired. Remove and add the domain again."
    ),
    Code.DNS_UNAVAILABLE: (
        "Easley could not check DNS right now. Try again later."
    ),
    Code.PROVIDER_UNAVAILABLE: (
        "Easley could not reach the domain service. Try again later."
    ),
    Code.PROVIDER_RATE_LIMITED: "The domain service is busy. Try again shortly.",
    Code.PROVIDER_REJECTED: (
        "The domain service refused this registration. Check the DNS records "
        "and try again."
    ),
    Code.PROVIDER_CONFLICT: (
        "This hostname is already registered. Contact support if you need help."
    ),
    Code.PROVIDER_NOT_FOUND: (
        "The domain registration is no longer present. Recheck or remove the "
        "domain."
    ),
    Code.PROVIDER_AMBIGUOUS: (
        "Easley could not confirm the domain registration result. Contact your "
        "Easley operator before continuing."
    ),
    Code.ROUTE_MISSING: "DNS does not point this hostname to Easley yet.",
    Code.ROUTE_MISMATCH: (
        "This hostname does not reach this Easley installation yet."
    ),
    Code.ROUTE_UNSAFE_ADDRESS: (
        "The hostname resolves to an address Easley cannot check."
    ),
    Code.ROUTE_UNAVAILABLE: (
        "Easley could not check the hostname over HTTPS right now. Try again "
        "later."
    ),
    Code.ROUTE_REDIRECTED: (
        "The hostname redirects instead of serving Easley directly. Check the "
        "DNS and redirect settings."
    ),
    Code.REQUEST_INVALID: "Review the request and try again.",
    Code.DOMAIN_NOT_FOUND: "That domain registration no longer exists.",
    Code.DOMAIN_FORBIDDEN: "You do not have permission to manage this domain.",
    Code.DOMAIN_CONFLICT: (
        "This request conflicts with an existing domain registration or app."
    ),
    Code.HOSTNAME_IN_WORKSPACE: (
        "This address is already set up in your workspace. Ask the person who set "
        "it up to remove it first, or choose another address."
    ),
    Code.HOSTNAME_TAKEN: (
        "This address already has an Easley registration. Use another address "
        "or contact Easley support if this address is yours."
    ),
    Code.HTTPS_REQUIRED: "Wait until HTTPS is ready before switching an existing website.",
    Code.DOMAIN_LIMIT_REACHED: (
        "This workspace has reached its custom-domain allowance."
    ),
    Code.DOMAIN_STALE: "This page is out of date. Reload it and try again.",
    Code.DOMAIN_BUSY: (
        "Easley is already checking this domain. Try again shortly."
    ),
    Code.DOMAIN_NOT_VERIFIED: "Verify domain ownership before choosing an app.",
    Code.APP_UNAVAILABLE: "Deploy or start the app before connecting the domain.",
    Code.HOSTING_DISABLED: (
        "Custom domains are turned off for this workspace. Ask an installation "
        "administrator to turn them on."
    ),
    Code.INTERNAL: (
        "Easley could not complete this domain action. Try again later."
    ),
}


def public_message(code: Code) -> str:
    """Return safe guidance for ``code``."""
    return PUBLIC_MESSAGES.get(
        code,
        "Easley could not complete this domain action. Try again later.",
    )


def problem(
    code: Code,
    cause: BaseException | None = None,
    *,
    retry_after: timedelta = timedelta(0),
) -> Problem:
    return Problem(code, cause=cause, retry_after=retry_after)


def temporary_problem(
    code: Code,
    cause: BaseException | None = None,
    *,
    retry_after: timedelta = timedelta(0),
) -> Problem:
    return Problem(
        code, temporary=True, retry_after=retry_after, cause=cause
    )


def code_of(error: BaseException | None) -> Code | None:
    """Return the public code carried by ``error``, or ``None``."""
    if isinstance(error, Problem):
        return error.code
    return None


def is_code(error: BaseException | None, code: Code) -> bool:
    return code_of(error) == code


def temporary(error: BaseException | None) -> bool:
    return isinstance(error, Problem) and error.temporary
