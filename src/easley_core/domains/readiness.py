"""Readiness policy for one custom hostname.

Route authority is assessed separately from app availability so a stopped app
does not revoke ownership or provider evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

__all__ = [
    "DEFAULT_EVIDENCE_MAX_AGE",
    "HostAssessment",
    "HostEvidence",
    "HostObservations",
    "assess_host",
]

DEFAULT_EVIDENCE_MAX_AGE = timedelta(hours=24)
"""Maximum age of successful connection evidence."""


@dataclass(frozen=True, slots=True)
class HostEvidence:
    """Latest successful observations for one hostname.

    Root and www hostnames are assessed independently.
    """

    ownership_at: datetime | None = None
    provider_at: datetime | None = None
    route_at: datetime | None = None
    app_available_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class HostObservations:
    """Confirmed failures and temporary conditions from the latest check."""

    ownership_confirmed_loss: bool = False
    provider_confirmed_loss: bool = False
    route_confirmed_loss: bool = False
    app_unavailable: bool = False
    temporary: bool = False


@dataclass(frozen=True, slots=True)
class HostAssessment:
    """Route authority and app availability for one hostname."""

    route_open: bool = False
    app_ready: bool = False
    ready: bool = False
    evidence_expired: bool = False
    needs_attention: bool = False


def assess_host(
    now: datetime,
    max_age: timedelta,
    evidence: HostEvidence,
    observations: HostObservations,
) -> HostAssessment:
    """Apply the evidence and confirmed-loss rules for one hostname."""
    if max_age <= timedelta(0):
        max_age = DEFAULT_EVIDENCE_MAX_AGE
    if (
        observations.ownership_confirmed_loss
        or observations.provider_confirmed_loss
        or observations.route_confirmed_loss
    ):
        return HostAssessment(needs_attention=True)

    def fresh(at: datetime | None) -> bool:
        return at is not None and at <= now and now - at <= max_age

    route_evidence = (
        fresh(evidence.ownership_at)
        and fresh(evidence.provider_at)
        and fresh(evidence.route_at)
    )
    if not route_evidence:
        return HostAssessment(evidence_expired=True, needs_attention=True)
    app_ready = (
        not observations.app_unavailable
        and fresh(evidence.app_available_at)
    )
    return HostAssessment(
        route_open=True,
        app_ready=app_ready,
        ready=app_ready,
        needs_attention=not app_ready and not observations.temporary,
    )
