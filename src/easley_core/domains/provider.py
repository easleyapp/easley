"""Narrow custom-hostname provider contract and observed registration state.

Provider adapters perform only external calls; callers persist intent and
provider handles before relying on a result. A returned error after an uncertain
create must be :class:`~easley_core.domains.errors.Code.PROVIDER_AMBIGUOUS`; the
free-plan API has no idempotency key, so callers fail closed instead of adopting
or retrying.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable

__all__ = [
    "Provider",
    "Registration",
    "RegistrationRequest",
    "RevalidateRequest",
    "ValidationError",
    "ValidationRecord",
]


@dataclass(frozen=True, slots=True)
class RegistrationRequest:
    """Create one exact non-wildcard hostname."""

    hostname: str


@dataclass(frozen=True, slots=True)
class RevalidateRequest:
    """Change supported validation settings; empty fields are omitted."""

    method: str = ""
    min_tls_version: str = ""


@dataclass(frozen=True, slots=True)
class ValidationRecord:
    """One provider-supplied DNS record.

    Values come from the current provider response; empty fields mean the
    response is incomplete.
    """

    type: str = ""
    name: str = ""
    value: str = ""
    status: str = ""


@dataclass(frozen=True, slots=True)
class ValidationError:
    """Provider status detail kept for operator diagnosis.

    Never render this to customers or write it to diagnostic logs.
    """

    code: int = 0
    message: str = ""


@dataclass(frozen=True, slots=True)
class Registration:
    """Provider-observed custom-hostname state."""

    id: str = ""
    hostname: str = ""
    status: str = ""
    ssl_status: str = ""
    certificate_method: str = ""
    min_tls_version: str = ""
    created_at: datetime | None = None
    validation_records: tuple[ValidationRecord, ...] = ()
    ownership_verification: ValidationRecord | None = None
    validation_errors: tuple[ValidationError, ...] = field(default=())

    @property
    def active(self) -> bool:
        """Report whether hostname and certificate are both active."""
        return self.status == "active" and self.ssl_status == "active"

    @property
    def incomplete(self) -> bool:
        """Report whether a follow-up read may populate missing values."""
        if not self.id:
            return True
        if self.active:
            return False
        if self.certificate_method == "txt" and not self.validation_records:
            return True
        return (
            self.ownership_verification is None and self.status == "pending"
        )


@runtime_checkable
class Provider(Protocol):
    """The custom-hostname API used by domain orchestration.

    Implementations perform no local state changes.
    """

    def create(self, request: RegistrationRequest) -> Registration: ...

    def get(self, registration_id: str) -> Registration: ...

    def list_by_hostname(
        self, hostname: str, limit: int
    ) -> list[Registration]: ...

    def revalidate(
        self, registration_id: str, request: RevalidateRequest
    ) -> Registration: ...

    def delete(self, registration_id: str) -> None: ...
