"""Read and write the durable workspace audit log."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import TYPE_CHECKING, Literal, TypedDict, Unpack

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from .identity.credentials import stamp, utcnow
from .store.models import App, User, WorkspaceAdminEvent

if TYPE_CHECKING:
    from .identity.signup import UserView

FREE_AUDIT_WINDOW = timedelta(days=14)
AUDIT_PAGE_SIZE = 20
AUDIT_EXPORT_SIZE = 1000
AuditSource = Literal["dashboard", "api", "mcp", "system", "unknown"]
_PREFIX = "easley-audit:"
_PREFIX_LEN = len(_PREFIX)
_DETAIL_LIMIT = 4096
_ADMIN_LABEL = "Installation administrator"
_SYSTEM_ACTIONS = {"oauth_grant_revoked_on_reuse", "domain_verified_automatically"}
_SYSTEM_ACTION_LIST = tuple(sorted(_SYSTEM_ACTIONS))
_APP_ID_PATTERN = re.compile(r"app_[0-9a-f]{32}")
_ACTION_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")
_ACTOR_NAME_SEPARATORS = re.compile(r"[.\s_-]+")
_SURROGATE = re.compile(r"[\ud800-\udfff]")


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
AUDIT_SOURCES = frozenset(_ENUMS["source"])
AUDIT_OUTCOMES = frozenset(_ENUMS["outcome"] | {"unknown"})
AUDIT_ACTOR_MAX_LENGTH = 320


@dataclass(frozen=True, slots=True)
class AuditFilter:
    """Normalized, immutable audit filter selection."""

    date_from: date | None = None
    date_to: date | None = None
    actor: str | None = None
    app_id: str | None = None
    action: str | None = None
    outcome: str | None = None
    source: str | None = None

    def __post_init__(self) -> None:
        for name in ("date_from", "date_to"):
            value = getattr(self, name)
            if value is not None and type(value) is not date:
                raise ValueError("audit date must be a calendar date")
        if (
            self.date_from is not None and self.date_to is not None
            and self.date_from > self.date_to
        ):
            raise ValueError("audit date range is reversed")
        for name in ("actor", "app_id", "action", "outcome", "source"):
            value = getattr(self, name)
            if value is None:
                continue
            if value == "":
                object.__setattr__(self, name, None)
                continue
            if not isinstance(value, str):
                raise ValueError("audit filter values must be text")
            if name == "actor":
                normalized = value.strip()
                if len(normalized) > AUDIT_ACTOR_MAX_LENGTH or (
                    normalized and not normalized.isprintable()
                ):
                    raise ValueError("invalid audit actor filter")
                object.__setattr__(self, name, normalized or None)
            elif name == "app_id":
                if _APP_ID_PATTERN.fullmatch(value) is None:
                    raise ValueError("invalid audit app filter")
            elif name == "action":
                if _ACTION_PATTERN.fullmatch(value) is None:
                    raise ValueError("invalid audit action filter")
            elif name == "outcome" and value not in AUDIT_OUTCOMES:
                raise ValueError("invalid audit outcome filter")
            elif name == "source" and value not in AUDIT_SOURCES:
                raise ValueError("invalid audit source filter")

    def as_params(self) -> dict[str, str]:
        """Return only the non-empty normalized query parameters."""
        params: dict[str, str] = {}
        if self.date_from is not None:
            params["from"] = self.date_from.isoformat()
        if self.date_to is not None:
            params["to"] = self.date_to.isoformat()
        for key in ("actor", "app_id", "action", "outcome", "source"):
            value = getattr(self, key)
            if value:
                params[key] = value
        return params


def _valid_field(key: str, value: object) -> bool:
    if key in _ENUMS:
        return isinstance(value, str) and value in _ENUMS[key]
    if key in _NUMBERS:
        return (type(value) is int and 0 <= value < 1 << 63) or (
            value is None and key in {"app_limit", "member_limit"}
        )
    if key in _TEXT:
        return (isinstance(value, str) and len(value) <= 253 and not _SURROGATE.search(value)) or (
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


def _first_json_values(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Use the same first-key rule as SQLite JSON extraction."""
    result: dict[str, object] = {}
    for name, value in pairs:
        result.setdefault(name, value)
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Non-JSON constant: {value}")


def _decode_history(event: WorkspaceAdminEvent) -> tuple[str, dict, bool]:
    """Decode one row without redaction, retaining legacy fallbacks."""
    detail = event.detail
    fields: dict = {}
    if detail.startswith(_PREFIX):
        raw = detail.removeprefix(_PREFIX)
        detail = ""
        fields = {"actor_type": "unknown", "outcome": "unknown"}
        if len(raw) <= _DETAIL_LIMIT:
            try:
                data = json.loads(
                    raw, object_pairs_hook=_first_json_values, parse_constant=_reject_json_constant,
                )
            except (ValueError, RecursionError):
                data = None
            if isinstance(data, dict) and type(data.get("version")) is int and data["version"] == 1:
                fields = _audit_fields(data)
                description = data.get("detail")
                if isinstance(description, str) and not _SURROGATE.search(description):
                    detail = description[:512]
    return detail, fields, event.action in _SYSTEM_ACTIONS


def history_subject_id(event: WorkspaceAdminEvent) -> int | None:
    """Return the stored subject account ID before viewer redaction."""
    _, fields, automatic = _decode_history(event)
    subject_id = fields.get("subject_user_id", event.actor_id if automatic else None)
    return subject_id if type(subject_id) is int else None


def visible_subject_ids(
    session: Session, workspace_id: int, events: Iterable[WorkspaceAdminEvent],
) -> frozenset[int]:
    """Authorize projected subjects for an owner view in one bounded query."""
    candidates = {
        subject_id for event in events
        if (subject_id := history_subject_id(event)) is not None
    }
    if not candidates:
        return frozenset()
    return frozenset(
        session.scalars(
            select(User.id).where(
                User.workspace_id == workspace_id,
                User.id.in_(candidates),
            )
        ).all()
    )


def project_history(
    event: WorkspaceAdminEvent, email: str, *,
    visible_subject_ids: Iterable[int] | None = None,
) -> dict[str, object]:
    """Decode and redact one history row for display or JSON export."""
    detail, fields, automatic = _decode_history(event)
    actor_type = fields.pop("actor_type", "system" if automatic else "account")
    subject_id = fields.pop("subject_user_id", event.actor_id if automatic else None)
    if email == _ADMIN_LABEL and subject_id == event.actor_id:
        subject_id = None
    if (
        visible_subject_ids is not None
        and subject_id is not None
        and subject_id not in visible_subject_ids
    ):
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


def _v1_document(event, prefixed):
    """Give SQLite JSON functions only bounded, valid version 1 documents."""
    raw = func.substr(event.detail, _PREFIX_LEN + 1)
    guarded = case(
        (and_(
            prefixed, func.length(event.detail) <= _PREFIX_LEN + _DETAIL_LIMIT,
            func.instr(event.detail, "\x00") == 0,
        ), raw),
    )
    valid = case((func.json_valid(guarded) == 1, guarded))
    return case(
        (and_(
            func.json_type(valid, "$.version") == "integer",
            func.json_extract(valid, "$.version") == 1,
        ), valid),
    )


def _projected_enum(document, prefixed, field: str, default, *, malformed="unknown"):
    value = func.json_extract(document, f"$.{field}")
    return case(
        (value.in_(sorted(_ENUMS[field])), value),
        (and_(prefixed, document.is_(None)), malformed),
        else_=default,
    )


def _recent_events(workspace_id: int, now: datetime):
    event = WorkspaceAdminEvent
    # The UTC suffix sorts after the fractional separator in RFC3339 timestamps.
    created = func.rtrim(event.created_at, "Z")
    return and_(
        event.workspace_id == workspace_id,
        created >= stamp(now - FREE_AUDIT_WINDOW).removesuffix("Z"),
    )


def audit_filter_choices(
    session: Session, workspace_id: int, now: datetime,
) -> tuple[list[str], dict[str, str]]:
    """List actions in the window, current apps, and apps referenced by recent events."""
    event = WorkspaceAdminEvent
    recent = _recent_events(workspace_id, now)
    actions = [
        action for action in session.scalars(select(event.action).where(recent).distinct())
        if _ACTION_PATTERN.fullmatch(action)
    ]
    prefixed = func.substr(event.detail, 1, _PREFIX_LEN) == _PREFIX
    app_id = func.json_extract(_v1_document(event, prefixed), "$.app_id")
    app_rows = session.execute(
        select(App.id, App.name, App.deleted_at).where(
            App.workspace_id == workspace_id,
            or_(App.deleted_at.is_(None), App.id.in_(select(app_id).where(recent))),
        ).order_by(App.name, App.deleted_at, App.id)
    )
    apps = {
        row.id: f"{row.name} (deleted)" if row.deleted_at else row.name
        for row in app_rows
    }
    return actions, apps


def _actor_matches(search: str):
    email = func.lower(User.email)
    if "@" in search:
        return func.instr(email, search.lower()) > 0
    # Accounts have no separate name field. Match the name in the email local part.
    name = func.substr(email, 1, func.instr(email, "@") - 1)
    for separator in "._-":
        name = func.replace(name, separator, "")
    term = _ACTOR_NAME_SEPARATORS.sub("", search.lower())
    return func.instr(name, term or None) > 0


def audit_page(
    session: Session, workspace_id: int, before: int, limit: int,
    *, owner_view: bool = False, now: datetime | None = None,
    filters: AuditFilter = AuditFilter(),
) -> tuple[list[tuple[WorkspaceAdminEvent, str]], int]:
    """Read one workspace's last 14 days of events in descending ID order."""
    event = WorkspaceAdminEvent
    actor_label = User.email
    if owner_view:
        actor_label = case(
            (User.workspace_id == workspace_id, User.email),
            else_=_ADMIN_LABEL,
        )
    conditions = [_recent_events(workspace_id, now or utcnow())]
    created = func.rtrim(event.created_at, "Z")
    if filters.date_from is not None:
        start = datetime.combine(filters.date_from, time.min, tzinfo=UTC)
        conditions.append(created >= stamp(start).removesuffix("Z"))
    if filters.date_to is not None and filters.date_to < date.max:
        end_day = filters.date_to + timedelta(days=1)
        end = datetime.combine(end_day, time.min, tzinfo=UTC)
        conditions.append(created < stamp(end).removesuffix("Z"))
    if filters.action is not None:
        conditions.append(event.action == filters.action)
    prefixed = func.substr(event.detail, 1, _PREFIX_LEN) == _PREFIX
    document = _v1_document(event, prefixed)
    automatic = event.action.in_(_SYSTEM_ACTION_LIST)
    if filters.app_id is not None:
        conditions.append(func.json_extract(document, "$.app_id") == filters.app_id)
    if filters.outcome is not None:
        conditions.append(_projected_enum(document, prefixed, "outcome", "accepted") == filters.outcome)
    if filters.source is not None:
        fallback = case((automatic, "system"), else_="unknown")
        conditions.append(
            _projected_enum(document, prefixed, "source", fallback, malformed=fallback) == filters.source
        )
    if filters.actor is not None:
        actor_type = _projected_enum(
            document, prefixed, "actor_type", case((automatic, "system"), else_="account"),
        )
        conditions.extend((actor_type == "account", _actor_matches(filters.actor)))
        if owner_view:
            conditions.append(User.workspace_id == workspace_id)
    query = select(event, actor_label).join(User, User.id == event.actor_id).where(*conditions)
    if before:
        query = query.where(event.id < before)
    rows = list(session.execute(query.order_by(event.id.desc()).limit(limit + 1)).tuples())
    if len(rows) > limit:
        return rows[:limit], rows[limit - 1][0].id
    return rows, 0
