"""Shared audit table, filter parsing, and download presentation."""

import csv
import io
import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlencode

from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from ..audit import (
    AUDIT_EXPORT_SIZE,
    AUDIT_PAGE_SIZE,
    AuditFilter,
    audit_filter_choices,
    audit_page,
    project_history,
    visible_subject_ids,
)
from ..identity.credentials import utcnow
from .context import AdminHistoryEvent, audit_action_label

_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_FILTER_KEYS = ("from", "to", "actor", "app_id", "action", "outcome", "source")
_FORMULA_PREFIXES = ("=", "+", "-", "@")
AUDIT_CSV_COLUMNS = (
    "id",
    "time",
    "actor_id",
    "actor_email",
    "actor_type",
    "subject_user_id",
    "action",
    "outcome",
    "source",
    "detail",
    "invite_id",
    "app_id",
    "operation_id",
    "source_version",
    "restored_from_version",
    "domain_id",
    "domain_group_id",
    "generation",
    "hostname",
    "method",
    "scope",
    "scopes",
    "resource",
    "client",
    "reason",
    "count",
    "credential_categories",
    "before",
    "after",
)


def audit_cursor(raw: str) -> int | None:
    """Parse a workspace audit ID cursor within SQLite's integer range."""
    if not raw:
        return 0
    if not re.fullmatch(r"[0-9]{1,19}", raw):
        return None
    value = int(raw)
    return value if 0 < value < 1 << 63 else None


def _query_values(query_params, key: str) -> list[str]:
    getter = getattr(query_params, "getlist", None)
    if getter is not None:
        return list(getter(key))
    value = query_params.get(key)
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _single_value(query_params, key: str) -> str | None:
    values = _query_values(query_params, key)
    if len(values) > 1:
        raise ValueError(f"duplicate audit {key} value")
    if not values:
        return None
    value = values[0]
    if not isinstance(value, str):
        raise ValueError(f"invalid audit {key} value")
    return value


def _parse_date(raw: str) -> date:
    if _DATE.fullmatch(raw) is None:
        raise ValueError("invalid audit date")
    try:
        return date.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError("invalid audit date") from exc


def parse_audit_filters(query_params) -> AuditFilter:
    """Validate and normalize the shared audit filter query values."""
    values = {}
    for key in _FILTER_KEYS:
        raw = _single_value(query_params, key)
        if raw is not None:
            raw = raw.strip()
        values[key] = raw if raw else None
    date_from = _parse_date(values["from"]) if values["from"] else None
    date_to = _parse_date(values["to"]) if values["to"] else None
    return AuditFilter(
        date_from=date_from,
        date_to=date_to,
        actor=values["actor"],
        app_id=values["app_id"],
        action=values["action"],
        outcome=values["outcome"],
        source=values["source"],
    )


def parse_audit_cursor(query_params, key: str) -> int:
    """Validate one exclusive audit cursor from a query mapping."""
    parsed = audit_cursor(_single_value(query_params, key) or "")
    if parsed is None:
        raise ValueError("invalid audit cursor")
    return parsed


def parse_audit_format(query_params) -> str:
    """Validate the download format, defaulting to JSON."""
    raw = _single_value(query_params, "format")
    if raw is None:
        return "json"
    value = raw.strip()
    if value not in {"json", "csv"}:
        raise ValueError("invalid audit export format")
    return value


def _project_rows(session: Session, workspace_id: int, rows, *, owner_view: bool) -> list[dict]:
    allowed = None
    if owner_view:
        allowed = visible_subject_ids(
            session, workspace_id, (event for event, _ in rows)
        )
    return [
        project_history(event, email, visible_subject_ids=allowed)
        for event, email in rows
    ]


@dataclass(frozen=True, slots=True)
class AuditTable:
    events: list[AdminHistoryEvent]
    next_before: int
    app_options: tuple[tuple[str, str], ...]
    action_options: tuple[tuple[str, str], ...]


def audit_entries(
    session: Session, workspace_id: int, before: int, *, owner_view: bool = False,
    filters: AuditFilter = AuditFilter(),
) -> AuditTable:
    """Return display rows, pagination, and dropdown choices for the workspace."""
    now = utcnow()
    rows, next_before = audit_page(
        session, workspace_id, before, AUDIT_PAGE_SIZE, owner_view=owner_view,
        now=now, filters=filters,
    )
    events = _project_rows(session, workspace_id, rows, owner_view=owner_view)
    actions, apps = audit_filter_choices(session, workspace_id, now)
    if filters.action and filters.action not in actions:
        actions.append(filters.action)
    if filters.app_id:
        apps.setdefault(filters.app_id, "Unknown app")
    return AuditTable(
        events=[AdminHistoryEvent.from_record(event, apps) for event in events],
        next_before=next_before,
        app_options=tuple(apps.items()),
        action_options=tuple(
            (action, audit_action_label(action)) for action in sorted(actions, key=audit_action_label)
        ),
    )


def audit_url(path: str, params: dict[str, str], *, fragment: str = "") -> str:
    """Build a page or export link from already validated options."""
    query = urlencode({key: value for key, value in params.items() if value})
    return path + (f"?{query}" if query else "") + (f"#{fragment}" if fragment else "")


def _csv_safe(value: str) -> str:
    """Neutralize spreadsheet formulas, including whitespace/control prefixes."""
    if not value:
        return value
    index = 0
    while index < len(value):
        character = value[index]
        if character.isspace() or unicodedata.category(character).startswith("C"):
            index += 1
            continue
        break
    dangerous = index < len(value) and value[index] in _FORMULA_PREFIXES
    leading_control = unicodedata.category(value[0]).startswith("C")
    if dangerous or leading_control:
        return "'" + value
    return value


def _csv_cell(value: object) -> str:
    if value is None:
        raw = ""
    elif isinstance(value, (dict, list, tuple)):
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    elif isinstance(value, bool):
        raw = "true" if value else "false"
    else:
        raw = str(value)
    return _csv_safe(raw)


def _csv_body(events: list[dict]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(AUDIT_CSV_COLUMNS)
    for event in events:
        writer.writerow([_csv_cell(event.get(column)) for column in AUDIT_CSV_COLUMNS])
    return buffer.getvalue().encode("utf-8")


def audit_export(
    session: Session, workspace_id: int, before: int, path: str, *,
    owner_view: bool = False, filters: AuditFilter = AuditFilter(),
    export_format: str = "json",
) -> JSONResponse | Response:
    """Return a bounded JSON or CSV download and its continuation URL."""
    if export_format not in {"json", "csv"}:
        raise ValueError("invalid audit export format")
    rows, next_before = audit_page(
        session, workspace_id, before, AUDIT_EXPORT_SIZE, owner_view=owner_view,
        filters=filters,
    )
    events = _project_rows(session, workspace_id, rows, owner_view=owner_view)
    headers = {
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": (
            f'attachment; filename="workspace-{workspace_id}-audit-'
            f'{before or "latest"}.{export_format}"'
        ),
    }
    next_url = (
        audit_url(path, {**filters.as_params(), "before": str(next_before), "format": export_format})
        if next_before
        else None
    )
    if next_url:
        headers["Link"] = f'<{next_url}>; rel="next"'
    if export_format == "csv":
        return Response(
            content=_csv_body(events),
            media_type="text/csv",
            headers=headers,
        )
    return JSONResponse({
        "workspace_id": workspace_id,
        "next": next_url,
        "events": events,
    }, headers=headers)
