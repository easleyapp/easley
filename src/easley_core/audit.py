"""Read and write the durable workspace audit log."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Literal, TypedDict, Unpack

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from .identity.credentials import stamp, utcnow
from .store.models import User, WorkspaceAdminEvent

if TYPE_CHECKING:
    from .identity.signup import UserView

FREE_AUDIT_WINDOW = timedelta(days=14)
AUDIT_PAGE_SIZE = 20
AUDIT_EXPORT_SIZE = 1000
AuditSource = Literal["dashboard", "api", "mcp", "system", "unknown"]
_PREFIX = "easley-audit:"
_DETAIL_LIMIT = 4096
_ADMIN_LABEL = "Installation administrator"
_SYSTEM_ACTIONS = {"oauth_grant_revoked_on_reuse", "domain_verified_automatically"}


class AuditChanges(TypedDict, total=False):
    app_limit: int | None
    member_limit: int | None
    join_mode: str
    admitted_domain: str | None
    custom_domains_enabled: bool
    public: bool
    team_editing: bool
    serving: str
    scopes: str


class AuditFields(TypedDict, total=False):
    source: AuditSource
    actor_type: Literal["account", "system", "unauthenticated"]
    subject_user_id: int
    outcome: str
    app_id: str | None
    operation_id: int | None
    source_version: int
    restored_from_version: int | None
    domain_id: str
    domain_group_id: str
    generation: int
    hostname: str
    method: str
    scope: str
    scopes: str
    resource: str
    client: str
    reason: str
    count: int
    credential_categories: list[str]
    before: AuditChanges
    after: AuditChanges


_ENUMS = {
    "source": {"dashboard", "api", "mcp", "system", "unknown"},
    "actor_type": {"account", "system", "unauthenticated"},
    "outcome": {"accepted", "completed", "failed", "cancelled", "skipped", "denied"},
    "method": {"email_link", "email_code", "member_password", "admin_password"},
    "scope": {"current_session", "all_sessions"},
    "resource": {"api", "mcp"},
    "reason": {
        "invalid_password", "invalid_code", "expired_proof", "used_proof",
        "password_reset", "member_removed", "first_password", "app_deleted",
        "consent_denied", "refresh_reuse",
    },
    "join_mode": {"email", "link", "domain"},
    "serving": {"pending", "serving", "suspended"},
}
_NUMBERS = {
    "subject_user_id", "operation_id", "source_version", "restored_from_version",
    "generation", "app_limit", "member_limit", "count",
}
_TEXT = {"app_id", "domain_id", "domain_group_id", "hostname", "admitted_domain", "client"}
_FLAGS = {"custom_domains_enabled", "public", "team_editing"}
_SCOPES = {"apps:read", "apps:manage", "apps:use", "mcp", "offline_access"}
_CATEGORIES = {"sessions", "handoffs", "proofs", "oauth_grants", "app_keys"}


def _valid_field(key: str, value: object) -> bool:
    if key in _ENUMS:
        return isinstance(value, str) and value in _ENUMS[key]
    if key in _NUMBERS:
        return (type(value) is int and value >= 0) or (
            value is None and key in {"app_limit", "member_limit"}
        )
    if key in _TEXT:
        return (isinstance(value, str) and len(value) <= 253) or (
            value is None and key == "admitted_domain"
        )
    if key in _FLAGS:
        return type(value) is bool
    if key == "scopes":
        return isinstance(value, str) and len(value) <= 64 and set(value.split()) <= _SCOPES
    if key == "credential_categories":
        return isinstance(value, list) and len(value) <= len(_CATEGORIES) and all(
            isinstance(item, str) and item in _CATEGORIES for item in value
        )
    return False


def _audit_fields(data: dict) -> dict:
    fields = {
        key: value for key, value in data.items()
        if key in AuditFields.__annotations__ and _valid_field(key, value)
    }
    for key in ("before", "after"):
        values = data.get(key)
        if isinstance(values, dict):
            fields[key] = {
                name: value for name, value in values.items()
                if name in AuditChanges.__annotations__ and _valid_field(name, value)
            }
    return fields


def record_history(
    session: Session,
    workspace_id: int,
    actor_id: int,
    action: str,
    now: datetime,
    *,
    detail: str = "",
    invite_id: str | None = None,
    **fields: Unpack[AuditFields],
) -> None:
    """Append a workspace event in the caller's transaction."""
    entry = WorkspaceAdminEvent(
        workspace_id=workspace_id, actor_id=actor_id, action=action,
        detail=detail, invite_id=invite_id, created_at=stamp(now),
    )
    if fields:
        text = json.dumps(
            {"version": 1, "detail": detail[:512], **_audit_fields(fields)},
            ensure_ascii=False, separators=(",", ":"),
        )
        entry.detail = _PREFIX + text
    session.add(entry)


def record_sign_in(
    session: Session, user: User | UserView, now: datetime, method: str, *, reason: str = "",
) -> None:
    """For failed authentication, the known account is only the subject."""
    fields: AuditFields = {"source": "dashboard", "method": method, "outcome": "completed"}
    if reason:
        fields.update(
            actor_type="unauthenticated", subject_user_id=user.id, outcome="failed", reason=reason,
        )
    detail = method.replace("_", " ").capitalize()
    if reason:
        detail += f": {reason.replace('_', ' ')}"
    record_history(session, user.workspace_id, user.id, "sign_in", now, detail=detail, **fields)


def record_credential_revocation(
    session: Session, user: User, actor_id: int, now: datetime, reason: str,
    categories: list[str],
) -> None:
    if categories:
        record_history(
            session, user.workspace_id, actor_id, "member_credentials_revoked", now,
            detail="Revoked " + ", ".join(name.replace("_", " ") for name in categories),
            source="dashboard", outcome="completed", reason=reason,
            subject_user_id=user.id, credential_categories=categories,
        )


def project_history(event: WorkspaceAdminEvent, email: str) -> dict[str, object]:
    """Decode and redact one history row for display or JSON export."""
    fields = {}
    detail = event.detail
    if detail.startswith(_PREFIX):
        raw = detail.removeprefix(_PREFIX)
        detail = ""
        fields = {"actor_type": "unknown", "outcome": "unknown"}
        if len(raw) <= _DETAIL_LIMIT:
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                data = None
            if isinstance(data, dict) and type(data.get("version")) is int and data["version"] == 1:
                fields = _audit_fields(data)
                if isinstance(data.get("detail"), str):
                    detail = data["detail"][:512]
    automatic = event.action in _SYSTEM_ACTIONS
    actor_type = fields.pop("actor_type", "system" if automatic else "account")
    subject_id = fields.pop("subject_user_id", event.actor_id if automatic else None)
    if email == _ADMIN_LABEL and subject_id == event.actor_id:
        subject_id = None
    return {
        "id": event.id,
        "time": event.created_at,
        "actor_id": event.actor_id if actor_type == "account" and email != _ADMIN_LABEL else None,
        "actor_email": email if actor_type == "account" else None,
        "actor_type": actor_type,
        "subject_user_id": subject_id,
        "action": event.action,
        "outcome": fields.pop("outcome", "accepted"),
        "source": fields.pop("source", "system" if automatic else "unknown"),
        "detail": detail,
        "invite_id": event.invite_id,
        **fields,
    }


def audit_page(
    session: Session, workspace_id: int, before: int, limit: int,
    *, owner_view: bool = False, now: datetime | None = None,
) -> tuple[list[tuple[WorkspaceAdminEvent, str]], int]:
    """Read one workspace's last 14 days of events in descending ID order."""
    event = WorkspaceAdminEvent
    actor = User.email
    if owner_view:
        actor = case(
            (User.workspace_id == workspace_id, User.email),
            else_=_ADMIN_LABEL,
        )
    cutoff = stamp((now or utcnow()) - FREE_AUDIT_WINDOW)
    # The UTC suffix sorts after the fractional separator in RFC3339 timestamps.
    query = select(event, actor).join(User, User.id == event.actor_id).where(
        event.workspace_id == workspace_id,
        func.rtrim(event.created_at, "Z") >= cutoff.removesuffix("Z"),
    )
    if before:
        query = query.where(event.id < before)
    rows = list(session.execute(query.order_by(event.id.desc()).limit(limit + 1)).tuples())
    if len(rows) > limit:
        return rows[:limit], rows[limit - 1][0].id
    return rows, 0
