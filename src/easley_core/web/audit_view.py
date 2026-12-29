"""Shared audit table and JSON export presentation."""

import re

from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from ..audit import AUDIT_EXPORT_SIZE, AUDIT_PAGE_SIZE, audit_page
from ..store.models import WorkspaceAdminEvent
from .context import AdminHistoryEvent

_SYSTEM_ACTIONS = {"oauth_grant_revoked_on_reuse", "domain_verified_automatically"}


def audit_cursor(raw: str) -> int | None:
    """Parse a workspace audit ID cursor within SQLite's integer range."""
    if not raw:
        return 0
    if not re.fullmatch(r"[0-9]{1,19}", raw):
        return None
    value = int(raw)
    return value if 0 < value < 1 << 63 else None


def audit_entries(
    session: Session, workspace_id: int, before: int, *, owner_view: bool = False,
) -> tuple[list[AdminHistoryEvent], int]:
    """Return display rows and the next audit cursor."""
    rows, next_before = audit_page(session, workspace_id, before, AUDIT_PAGE_SIZE, owner_view=owner_view)
    return [
        AdminHistoryEvent.from_record(event, "Easley" if event.action in _SYSTEM_ACTIONS else email)
        for event, email in rows
    ], next_before


def _export_event(event: WorkspaceAdminEvent, email: str) -> dict[str, object]:
    automatic = event.action in _SYSTEM_ACTIONS
    return {
        "id": event.id,
        "time": event.created_at,
        "actor_id": None if automatic else event.actor_id,
        "actor_email": None if automatic else email,
        "actor_type": "system" if automatic else "account",
        "subject_user_id": event.actor_id if automatic else None,
        "action": event.action,
        "outcome": "accepted",
        "detail": event.detail,
        "invite_id": event.invite_id,
    }


def audit_export(
    session: Session, workspace_id: int, before: int, path: str, *, owner_view: bool = False,
) -> JSONResponse:
    """Return a bounded JSON download and its continuation URL."""
    rows, next_before = audit_page(session, workspace_id, before, AUDIT_EXPORT_SIZE, owner_view=owner_view)
    headers = {
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": f'attachment; filename="workspace-{workspace_id}-audit-{before or "latest"}.json"',
    }
    next_url = f"{path}?before={next_before}" if next_before else None
    if next_url:
        headers["Link"] = f'<{next_url}>; rel="next"'
    return JSONResponse({
        "workspace_id": workspace_id,
        "next": next_url,
        "events": [_export_event(event, email) for event, email in rows],
    }, headers=headers)
