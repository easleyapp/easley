"""Read-only workspace Activity page.

The handler validates filters and scopes every query to the active control
session's workspace. Stored paths exclude query strings. Headers, cookies
and credentials never reach this page.
"""

from __future__ import annotations

import logging
import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Mapping
from urllib.parse import urlencode

from fastapi import APIRouter, Request
from sqlalchemy.exc import SQLAlchemyError
from starlette.responses import HTMLResponse, Response

from ..activity import (
    AUTH_API,
    AUTH_APP_KEY,
    AUTH_MCP,
    AUTH_PUBLIC,
    AUTH_SESSION,
    EVENT_REQUEST,
    EVENT_VISIBILITY,
    ActivityEvent,
    ActivityQuery,
    activity_cursor,
    cursor_store_time,
    list_activity,
)
from ..identity.http import current_identity
from .context import ActivityData, ActivityFilter, ActivityView
from .dashboard_routes import (
    _READ,
    _attach_cookies,
    _error_page,
    _page,
    _redirect,
    _redirect_path,
    _session_csrf,
    _signed_in_chrome,
    _workspace_name,
)

router = APIRouter()
_LOG = logging.getLogger(__name__)

_DEFAULT_LIMIT = 100
_MAX_LIMIT = 200
_APP_ID = re.compile(r"app_[0-9a-f]{32}")
_APP_NAME = re.compile(r"[a-z0-9-]{3,30}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_SIGNED_INT = re.compile(r"[+-]?[0-9]+")
_RFC3339 = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_STATUS_CLASSES = frozenset({"2xx", "3xx", "4xx", "5xx"})


def _day(raw: str) -> datetime | None:
    if _DAY.fullmatch(raw) is None:
        return None
    try:
        return datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        return None


def _integer(raw: str) -> int | None:
    if _SIGNED_INT.fullmatch(raw) is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _cursor_at(raw: str) -> datetime | None:
    if _RFC3339.fullmatch(raw) is None:
        return None
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return None
    return value.astimezone(UTC)


def parse_activity_query(
    query: Mapping[str, str],
) -> tuple[ActivityQuery, ActivityFilter] | None:
    """Validate filter controls and return the store and form values."""
    selection = ActivityQuery(workspace_id=0, limit=_DEFAULT_LIMIT)
    view = ActivityFilter()

    raw = (query.get("app") or "").strip()
    if raw:
        view.app = raw
        if _APP_ID.fullmatch(raw) is not None:
            selection = replace(selection, app_id=raw)
        elif _APP_NAME.fullmatch(raw) is not None:
            selection = replace(selection, name=raw)
        else:
            return None

    raw = (query.get("event") or "").strip()
    if raw:
        if raw not in (EVENT_REQUEST, EVENT_VISIBILITY):
            return None
        view.event = raw
        selection = replace(selection, event=raw)

    raw = (query.get("status") or "").strip()
    if raw:
        if raw not in _STATUS_CLASSES:
            return None
        view.status = raw
        selection = replace(selection, status_class=raw)

    raw = (query.get("from") or "").strip()
    if raw:
        day = _day(raw)
        if day is None:
            return None
        view.from_ = raw
        selection = replace(selection, since=day)

    raw = (query.get("to") or "").strip()
    if raw:
        day = _day(raw)
        if day is None:
            return None
        view.to = raw
        selection = replace(selection, until=day + timedelta(days=1))

    raw_before = (query.get("before") or "").strip()
    raw_at = (query.get("before_at") or "").strip()
    if raw_before or raw_at:
        before = _integer(raw_before)
        at = _cursor_at(raw_at)
        if before is None or before <= 0 or at is None:
            return None
        selection = replace(
            selection,
            before_id=before,
            before_at=at,
            before_at_text=cursor_store_time(raw_at, at),
        )

    raw = (query.get("limit") or "").strip()
    if raw:
        limit = _integer(raw)
        if limit is None or limit <= 0 or limit > _MAX_LIMIT:
            return None
        selection = replace(selection, limit=limit)

    return selection, view


def _auth_label(auth: str) -> str:
    return {
        AUTH_SESSION: "Signed-in",
        AUTH_APP_KEY: "App key",
        AUTH_PUBLIC: "Public",
        AUTH_MCP: "MCP",
        AUTH_API: "API",
    }.get(auth, auth)


def _display_time(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    value = value.astimezone(UTC)
    return (
        f"{value.year:04d}-{value.month:02d}-{value.day:02d} "
        f"{value.hour:02d}:{value.minute:02d}:{value.second:02d} UTC"
    )


def activity_row(event: ActivityEvent) -> ActivityView:
    """Convert one stored event into display fields with no payload data."""
    row = ActivityView(
        time=_display_time(event.created_at),
        app=event.name,
        auth=_auth_label(event.auth),
    )
    if event.actor_email:
        row.actor = event.actor_email
    elif event.auth == AUTH_PUBLIC:
        row.actor = "Public"
    else:
        row.actor = "Unknown"
    if not row.app:
        row.app = "Unknown app"
    if event.event == EVENT_VISIBILITY:
        row.visibility = True
        row.detail = event.detail
        return row
    row.method = event.method
    row.path = event.path
    row.status = str(event.status)
    row.duration = f"{event.duration_ms} ms"
    return row


def activity_older_url(
    query: Mapping[str, str], last: ActivityEvent
) -> str:
    """Keep the active filters and move the cursor to the last row."""
    pairs: list[tuple[str, str]] = []
    for key in ("app", "event", "status", "from", "to", "limit"):
        value = query.get(key) or ""
        if value:
            pairs.append((key, value))
    pairs.append(("before", str(last.id)))
    pairs.append(("before_at", activity_cursor(last)))
    return "/activity?" + urlencode(sorted(pairs))


@router.api_route("/activity/", methods=_READ)
def old_activity(request: Request) -> Response:
    return _redirect_path(request, "/activity")


@router.api_route("/activity", methods=_READ)
def activity(request: Request) -> HTMLResponse:
    state = request.app.state
    try:
        identity = current_identity(state.database, state.config, request)
    except SQLAlchemyError:
        identity = None
    if identity is None:
        return _redirect("/dashboard/")

    parsed = parse_activity_query(request.query_params)
    if parsed is None:
        return _error_page(
            state, 400, "That activity filter is not valid."
        )
    selection, view = parsed
    selection = replace(selection, workspace_id=identity.workspace.id)
    try:
        events = list_activity(state.database, selection)
    except (SQLAlchemyError, ValueError):
        _LOG.error("activity: list activity failed", exc_info=True)
        return _error_page(
            state,
            500,
            "Easley could not read the activity log. Try again.",
        )

    older_url = ""
    if len(events) == selection.limit:
        older_url = activity_older_url(request.query_params, events[-1])
    csrf, cookies = _session_csrf(state, request, identity)
    data = ActivityData(
        chrome=_signed_in_chrome(state, identity, csrf),
        email=identity.user.email,
        workspace_name=_workspace_name(identity.workspace),
        rows=[activity_row(event) for event in events],
        filter=view,
        older_url=older_url,
        empty=not events,
    )
    return _attach_cookies(_page(request, "activity", data), cookies)
