"""Safe app custom-domain projections shared by REST, MCP and dashboard.

A projection reports only verified same-app bindings with current route
evidence. Hostnames are normalized and sorted; malformed rows are omitted
instead of echoed. Provider identity, ownership proof and raw provider errors
never appear here.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from ..config import Config
from ..store import models
from .store import SERVING_EVIDENCE_TTL

CONNECTED = "connected"
PENDING = "pending"

_INTENT_PREPARE = "prepare"
_INTENT_CONNECT = "connect"
_DESIRED_DELETED = "deleted"


def native_url(config: Config, origin: str) -> str:
    """Return the immutable native app address for one stored origin label."""
    if not origin:
        return ""
    return config.site_origin(origin).rstrip("/") + "/"


def valid_projected_hostname(host: str) -> bool:
    """Accept only the normalized lowercase DNS names a binding may project."""
    if (
        not host
        or len(host) > 253
        or host.startswith(".")
        or host.endswith(".")
        or ".." in host
        or "." not in host
    ):
        return False
    return all(
        ("a" <= c <= "z") or ("0" <= c <= "9") or c in "-." for c in host
    )


def app_domain_projection(
    session, config: Config, app: Any, now: datetime
) -> list[dict[str, Any]]:
    """Project one app's verified custom addresses in hostname order."""
    rows = session.execute(
        select(models.CustomDomain)
        .join(
            models.CustomDomainGroup,
            models.CustomDomainGroup.id == models.CustomDomain.group_id,
        )
        .where(
            models.CustomDomain.workspace_id == app.workspace_id,
            models.CustomDomainGroup.app_id == app.id,
        )
        .order_by(models.CustomDomain.created_at, models.CustomDomain.id)
    ).scalars().all()
    groups: dict[str, models.CustomDomainGroup | None] = {}
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for row in rows:
        if (
            row.verified_at is None
            or not valid_projected_hostname(row.hostname)
            or row.hostname in seen
        ):
            continue
        if row.group_id not in groups:
            groups[row.group_id] = session.scalar(
                select(models.CustomDomainGroup).where(
                    models.CustomDomainGroup.id == row.group_id,
                    models.CustomDomainGroup.workspace_id == app.workspace_id,
                )
            )
        group = groups[row.group_id]
        if (
            group is None
            or group.app_id != app.id
            or group.removed_at is not None
            or group.verified_at is None
            or group.intent not in (_INTENT_PREPARE, _INTENT_CONNECT)
        ):
            continue
        status = PENDING
        binding = session.execute(
            select(models.CustomDomain, models.CustomDomainGroup)
            .join(
                models.CustomDomainGroup,
                models.CustomDomainGroup.id
                == models.CustomDomain.group_id,
            )
            .where(
                models.CustomDomain.hostname == row.hostname,
                models.CustomDomain.verified_at.is_not(None),
            )
            .limit(1)
        ).first()
        if binding is not None:
            binding_row, binding_group = binding
            if _binding_matches(
                binding_row, binding_group, row, group, app
            ) and _binding_connected(binding_row, binding_group, app, now):
                if _route_connected(group, row, now):
                    status = CONNECTED
        seen.add(row.hostname)
        out.append(
            {
                "hostname": row.hostname,
                "url": f"{config.serving_scheme}://{row.hostname}/",
                "status": status,
                "redirect": row.role == "www",
            }
        )
    out.sort(key=lambda item: item["hostname"])
    return out


def preferred_url(domains: list[dict[str, Any]], native: str) -> str:
    """Return the connected primary custom address, or the native address."""
    for domain in domains:
        if domain["redirect"] or domain["status"] != CONNECTED:
            continue
        return domain["url"]
    return native


def _binding_matches(
    binding_row: models.CustomDomain,
    binding_group: models.CustomDomainGroup,
    row: models.CustomDomain,
    group: models.CustomDomainGroup,
    app: Any,
) -> bool:
    """Reject a current binding that another registration or app owns."""
    return (
        binding_row.id == row.id
        and binding_group.id == group.id
        and binding_group.app_id == app.id
        and binding_row.workspace_id == app.workspace_id
        and binding_group.generation == group.generation
    )


def _binding_connected(
    binding_row: models.CustomDomain,
    binding_group: models.CustomDomainGroup,
    app: Any,
    now: datetime,
) -> bool:
    """Report the stored binding as connected without requiring a live app."""
    app_exists = app.deleted_at is None and app.desired != _DESIRED_DELETED
    return (
        binding_row.verified_at is not None
        and binding_group.verified_at is not None
        and binding_group.removed_at is None
        and binding_group.intent == _INTENT_CONNECT
        and bool(binding_group.app_id)
        and app_exists
        and _fresh_evidence(binding_row, binding_group, now)
    )


def _route_connected(
    group: models.CustomDomainGroup,
    host: models.CustomDomain,
    now: datetime,
) -> bool:
    """Require current route evidence for the exact binding generation."""
    if (
        group.removed_at is not None
        or group.verified_at is None
        or host.verified_at is None
        or group.intent != _INTENT_CONNECT
        or group.generation <= 0
    ):
        return False
    evidence = _instant(host.serving_evidence_at)
    if evidence is None or evidence > now:
        return False
    return (
        evidence + SERVING_EVIDENCE_TTL > now
        and host.serving_evidence_generation == group.generation
    )


def _fresh_evidence(
    host: models.CustomDomain,
    group: models.CustomDomainGroup,
    now: datetime,
) -> bool:
    evidence = _instant(host.serving_evidence_at)
    return (
        evidence is not None
        and evidence <= now
        and evidence + SERVING_EVIDENCE_TTL > now
        and host.serving_evidence_generation == group.generation
    )


def _instant(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        value = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return None
    return value.astimezone(UTC)
