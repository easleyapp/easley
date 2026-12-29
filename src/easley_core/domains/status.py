"""Safe public projection of provider observations.

Raw provider messages, account identifiers and internal status strings never
reach customers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from .hostname import relative_dns_name
from .provider import Registration, ValidationError, ValidationRecord

__all__ = [
    "DNSInstruction",
    "InstructionPurpose",
    "PublicPhase",
    "PublicReason",
    "PublicState",
    "attention_ssl_status",
    "attention_status",
    "map_registration",
    "routing_instruction",
    "validation_caa",
]


class PublicPhase(StrEnum):
    PREPARING = "preparing"
    PENDING_DNS = "pending_dns"
    READY = "ready"
    NEEDS_ATTENTION = "needs_attention"
    UNAVAILABLE = "unavailable"


class PublicReason(StrEnum):
    NONE = ""
    AWAITING_PROVIDER = "awaiting_provider"
    AWAITING_DNS = "awaiting_dns"
    CERTIFICATE_VALIDATION = "certificate_validation"
    CERTIFICATE_AUTHORITY_BLOCKED = "certificate_authority_blocked"
    PROVIDER_BLOCKED = "provider_blocked"
    PROVIDER_MOVED = "provider_moved"
    PROVIDER_INACTIVE = "provider_inactive"
    PROVIDER_UNAVAILABLE = "provider_unavailable"


class InstructionPurpose(StrEnum):
    HOSTNAME_VALIDATION = "hostname_validation"
    CERTIFICATE_VALIDATION = "certificate_validation"
    ROUTING = "routing"


@dataclass(frozen=True, slots=True)
class DNSInstruction:
    """One public DNS record instruction."""

    purpose: InstructionPurpose
    type: str
    name: str
    full_name: str
    value: str
    ttl: str = "Auto"


@dataclass(slots=True)
class PublicState:
    """The safe projection of raw provider state."""

    phase: PublicPhase = PublicPhase.PREPARING
    reason: PublicReason = PublicReason.NONE
    hostname_active: bool = False
    certificate_active: bool = False
    instructions: list[DNSInstruction] = field(default_factory=list)


def map_registration(reg: Registration) -> PublicState:
    """Map provider status to safe labels and current DNS instructions."""
    state = PublicState(
        hostname_active=reg.status == "active",
        certificate_active=reg.ssl_status == "active",
    )
    if reg.active:
        state.phase = PublicPhase.READY
        return state
    if not reg.status and not reg.id:
        state.phase = PublicPhase.PREPARING
        state.reason = PublicReason.AWAITING_PROVIDER
        return state
    if attention_status(reg.status) or attention_ssl_status(reg.ssl_status):
        state.phase = PublicPhase.NEEDS_ATTENTION
        state.reason = _attention_reason(reg)
        return state
    if reg.certificate_method == "txt" and not state.certificate_active:
        state.instructions.extend(
            _txt_instructions(
                reg.validation_records, InstructionPurpose.CERTIFICATE_VALIDATION
            )
        )
    if reg.ownership_verification is not None and not state.hostname_active:
        record = reg.ownership_verification
        record_type = record.type or "TXT"
        if record.name and record.value:
            state.instructions.append(
                DNSInstruction(
                    purpose=InstructionPurpose.HOSTNAME_VALIDATION,
                    type=record_type.upper(),
                    name=relative_dns_name(record.name),
                    full_name=record.name,
                    value=record.value,
                )
            )
    if state.instructions:
        state.phase = PublicPhase.PENDING_DNS
        state.reason = PublicReason.AWAITING_DNS
        return state
    if validation_caa(reg.validation_errors):
        state.phase = PublicPhase.NEEDS_ATTENTION
        state.reason = PublicReason.CERTIFICATE_AUTHORITY_BLOCKED
        return state
    if reg.validation_errors:
        state.phase = PublicPhase.NEEDS_ATTENTION
        state.reason = PublicReason.CERTIFICATE_VALIDATION
        return state
    state.phase = PublicPhase.PREPARING
    state.reason = PublicReason.AWAITING_PROVIDER
    return state


_ATTENTION_STATUS = frozenset(
    {
        "blocked",
        "pending_blocked",
        "moved",
        "deleted",
        "pending_deletion",
        "pending_expiration",
        "expired",
        "inactive",
        "deactivating",
        "pending_cleanup",
        "test_blocked",
        "test_failed",
        "initializing_timed_out",
        "validation_timed_out",
        "issuance_timed_out",
        "deployment_timed_out",
        "deletion_timed_out",
    }
)

_ATTENTION_SSL_STATUS = frozenset(
    {
        "deleted",
        "expired",
        "deactivating",
        "inactive",
        "pending_cleanup",
        "initializing_timed_out",
        "validation_timed_out",
        "issuance_timed_out",
        "deployment_timed_out",
        "deletion_timed_out",
    }
)


def attention_status(status: str) -> bool:
    return status in _ATTENTION_STATUS


def attention_ssl_status(status: str) -> bool:
    return status in _ATTENTION_SSL_STATUS


def _attention_reason(reg: Registration) -> PublicReason:
    if reg.status == "moved":
        return PublicReason.PROVIDER_MOVED
    if reg.status == "blocked":
        return PublicReason.PROVIDER_BLOCKED
    if reg.status in {
        "deleted",
        "pending_deletion",
        "pending_expiration",
        "expired",
        "inactive",
        "deactivating",
    }:
        return PublicReason.PROVIDER_INACTIVE
    if validation_caa(reg.validation_errors):
        return PublicReason.CERTIFICATE_AUTHORITY_BLOCKED
    if reg.validation_errors or "timed_out" in reg.ssl_status:
        return PublicReason.CERTIFICATE_VALIDATION
    return PublicReason.PROVIDER_INACTIVE


def _txt_instructions(
    records: tuple[ValidationRecord, ...], purpose: InstructionPurpose
) -> list[DNSInstruction]:
    out: list[DNSInstruction] = []
    seen: set[tuple[str, str, str]] = set()
    for record in records:
        if not record.name or not record.value or record.status == "active":
            continue
        record_type = record.type or "TXT"
        key = (record_type, record.name, record.value)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            DNSInstruction(
                purpose=purpose,
                type=record_type.upper(),
                name=relative_dns_name(record.name),
                full_name=record.name,
                value=record.value,
            )
        )
    return out


def validation_caa(errors: tuple[ValidationError, ...]) -> bool:
    return any("caa" in error.message.lower() for error in errors)


def routing_instruction(hostname: str, target: str) -> DNSInstruction:
    """Return the final CNAME guidance for one hostname.

    Root hosts use ``@`` and rely on the provider's CNAME flattening or ALIAS
    support.
    """
    return DNSInstruction(
        purpose=InstructionPurpose.ROUTING,
        type="CNAME",
        name=relative_dns_name(hostname),
        full_name=hostname,
        value=target,
    )
