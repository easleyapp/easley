"""Bounded activity recording and the workspace-scoped activity reader.

Request handlers enqueue events without blocking app traffic. A background
thread batches inserts into ``app_activity``. A full or closed queue drops
the event and increments :attr:`ActivityWriter.dropped`.

Callers supply only projected metadata. Events carry no query string, header,
cookie, client IP, request body, credential value or provider detail. The helper
:func:`request_event` removes a query or fragment from an app-relative path so a
caller cannot accidentally persist one.
"""

from __future__ import annotations

import logging
import queue
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import desc, select, text

from .config import Config
from .identity.credentials import stamp, utcnow
from .store import models
from .store.database import Database

__all__ = [
    "AUTH_API",
    "AUTH_APP_KEY",
    "AUTH_MCP",
    "AUTH_PUBLIC",
    "AUTH_SESSION",
    "EVENT_REQUEST",
    "EVENT_VISIBILITY",
    "ActivityEvent",
    "ActivityQuery",
    "ActivitySink",
    "ActivityWriter",
    "NullActivitySink",
    "activity_cursor",
    "cleanup_activity",
    "cursor_store_time",
    "format_activity_time",
    "insert_activity",
    "is_static_asset_request",
    "list_activity",
    "request_event",
    "writer_from_config",
]

EVENT_REQUEST = "request"
EVENT_VISIBILITY = "visibility"
_EVENTS = frozenset({EVENT_REQUEST, EVENT_VISIBILITY})

AUTH_SESSION = "session"
AUTH_APP_KEY = "app_key"
AUTH_PUBLIC = "public"
AUTH_MCP = "mcp"
AUTH_API = "api"

MAX_PATH = 1024
_DEFAULT_LIMIT = 100
_MAX_LIMIT = 200
_ACTIVITY_TIME = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]{1,9}))?Z"
)
_STATIC_ASSET_EXTENSIONS = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".css",
        ".map",
        ".svg",
        ".ico",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".avif",
        ".bmp",
        ".tif",
        ".tiff",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".wasm",
    }
)

_LOG = logging.getLogger(__name__)


def format_activity_time(value: datetime) -> str:
    """Encode a timestamp in the store's fixed-width UTC activity layout."""
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    value = value.astimezone(UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond:06d}000Z"


def _parse_activity_time(raw: str) -> datetime | None:
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return None
    return value.astimezone(UTC)


def activity_cursor(event: ActivityEvent) -> str:
    """Return a UTC cursor that preserves the stored fractional seconds."""
    raw = event.created_at_text
    match = _ACTIVITY_TIME.fullmatch(raw) if raw else None
    if match is not None:
        fraction = (match.group(2) or "").rstrip("0")
        suffix = f".{fraction}" if fraction else ""
        return f"{match.group(1)}{suffix}Z"
    value = event.created_at
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    return stamp(value)


def cursor_store_time(raw: str, parsed: datetime) -> str:
    """Normalize a submitted cursor to the store's fixed-width UTC layout."""
    match = _ACTIVITY_TIME.fullmatch(raw)
    if match is not None:
        fraction = (match.group(2) or "").ljust(9, "0")
        return f"{match.group(1)}.{fraction}Z"
    return format_activity_time(parsed)


def _truncate(value: str, limit: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= limit:
        return value
    return encoded[:limit].decode("utf-8", "ignore")


@dataclass(frozen=True, slots=True)
class ActivityEvent:
    """One projected hosted-app event.

    Request rows use ``method``, ``path``, ``status``, ``duration_ms`` and
    ``bytes``. Visibility rows use ``detail``. ``created_at_text`` preserves the
    stored nanosecond timestamp so a page cursor does not lose precision.
    """

    created_at: datetime
    workspace_id: int
    id: int = 0
    app_id: str = ""
    name: str = ""
    event: str = EVENT_REQUEST
    actor_user_id: int = 0
    actor_email: str = ""
    auth: str = ""
    method: str = ""
    path: str = ""
    status: int = 0
    duration_ms: int = 0
    bytes: int = 0
    detail: str = ""
    created_at_text: str = field(default="", compare=False, repr=False)


@dataclass(frozen=True, slots=True)
class ActivityQuery:
    """A workspace-scoped activity page selection.

    ``before_at`` and ``before_id`` form one cursor and must be supplied
    together. ``before_at_text`` optionally carries the fixed-width stored
    timestamp and takes precedence over the datetime form.
    """

    workspace_id: int
    app_id: str = ""
    name: str = ""
    event: str = ""
    status_class: str = ""
    since: datetime | None = None
    until: datetime | None = None
    before_at: datetime | None = None
    before_at_text: str = ""
    before_id: int = 0
    limit: int = _DEFAULT_LIMIT


def request_event(
    *,
    created_at: datetime,
    workspace_id: int,
    app_id: str,
    name: str,
    event: str = EVENT_REQUEST,
    actor_user_id: int = 0,
    actor_email: str = "",
    auth: str = "",
    method: str = "",
    path: str = "",
    status: int = 0,
    duration_ms: int = 0,
    bytes: int = 0,
    detail: str = "",
) -> ActivityEvent:
    """Build one caller-projected event with any query string removed."""
    clean_path, _, _ = path.partition("?")
    clean_path, _, _ = clean_path.partition("#")
    return ActivityEvent(
        created_at=created_at,
        workspace_id=workspace_id,
        app_id=app_id,
        name=name,
        event=event,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        auth=auth,
        method=method,
        path=clean_path,
        status=status,
        duration_ms=duration_ms,
        bytes=bytes,
        detail=detail,
    )


def _normalize(event: ActivityEvent) -> ActivityEvent | None:
    if event.workspace_id <= 0 or event.event not in _EVENTS:
        return None
    clean_path, _, _ = event.path.partition("?")
    clean_path, _, _ = clean_path.partition("#")
    value = event.created_at
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    return ActivityEvent(
        created_at=value.astimezone(UTC),
        workspace_id=event.workspace_id,
        id=event.id,
        app_id=_truncate(event.app_id, 64),
        name=_truncate(event.name, 30),
        event=event.event,
        actor_user_id=event.actor_user_id,
        actor_email=_truncate(event.actor_email, 254),
        auth=_truncate(event.auth, 16),
        method=_truncate(event.method, 16),
        path=_truncate(clean_path, MAX_PATH),
        status=event.status,
        duration_ms=event.duration_ms,
        bytes=event.bytes,
        detail=_truncate(event.detail, 128),
        created_at_text=event.created_at_text,
    )


def is_static_asset_request(method: str, path: str) -> bool:
    """Report whether a GET or HEAD request targets an omitted static asset."""
    if method not in ("GET", "HEAD"):
        return False
    clean_path, _, _ = path.partition("?")
    dot = clean_path.rfind(".")
    if dot < 0:
        return False
    return clean_path[dot:].lower() in _STATIC_ASSET_EXTENSIONS


def _row_values(event: ActivityEvent) -> dict[str, object]:
    return {
        "created_at": format_activity_time(event.created_at),
        "workspace_id": event.workspace_id,
        "app_id": event.app_id,
        "name": event.name,
        "event": event.event,
        "actor_user_id": event.actor_user_id,
        "actor_email": event.actor_email,
        "auth": event.auth,
        "method": event.method,
        "path": event.path,
        "status": event.status,
        "duration_ms": event.duration_ms,
        "bytes": event.bytes,
        "detail": event.detail,
    }


def insert_activity(session, events: list[ActivityEvent]) -> int:
    """Add a batch to a caller-owned transaction and return the accepted count."""
    rows: list[models.AppActivity] = []
    for event in events:
        normalized = _normalize(event)
        if normalized is not None:
            rows.append(models.AppActivity(**_row_values(normalized)))
    if not rows:
        return 0
    session.add_all(rows)
    return len(rows)


def list_activity(database: Database, selection: ActivityQuery) -> list[ActivityEvent]:
    """Read one bounded page for one workspace, newest first."""
    if selection.workspace_id <= 0:
        raise ValueError("activity workspace is required")
    limit = selection.limit
    if limit <= 0:
        limit = _DEFAULT_LIMIT
    if limit > _MAX_LIMIT:
        limit = _MAX_LIMIT
    conditions = [models.AppActivity.workspace_id == selection.workspace_id]
    if selection.app_id:
        conditions.append(models.AppActivity.app_id == selection.app_id)
    if selection.name:
        conditions.append(models.AppActivity.name == selection.name)
    if selection.event:
        if selection.event not in _EVENTS:
            raise ValueError("invalid activity event")
        conditions.append(models.AppActivity.event == selection.event)
    status = selection.status_class
    if status == "2xx":
        conditions.append(
            (models.AppActivity.status >= 200)
            & (models.AppActivity.status < 300)
        )
    elif status == "3xx":
        conditions.append(
            (models.AppActivity.status >= 300)
            & (models.AppActivity.status < 400)
        )
    elif status == "4xx":
        conditions.append(
            (models.AppActivity.status >= 400)
            & (models.AppActivity.status < 500)
        )
    elif status == "5xx":
        conditions.append(
            (models.AppActivity.status >= 500)
            & (models.AppActivity.status < 600)
        )
    elif status:
        raise ValueError("invalid activity status class")
    if selection.since is not None:
        conditions.append(
            models.AppActivity.created_at
            >= format_activity_time(selection.since)
        )
    if selection.until is not None:
        conditions.append(
            models.AppActivity.created_at
            < format_activity_time(selection.until)
        )
    if selection.before_at is not None or selection.before_id != 0:
        if selection.before_at is None or selection.before_id <= 0:
            raise ValueError("activity cursor requires both time and id")
        cursor = selection.before_at_text or format_activity_time(
            selection.before_at
        )
        conditions.append(
            (models.AppActivity.created_at < cursor)
            | (
                (models.AppActivity.created_at == cursor)
                & (models.AppActivity.id < selection.before_id)
            )
        )
    with database.read() as session:
        rows = session.scalars(
            select(models.AppActivity)
            .where(*conditions)
            .order_by(
                desc(models.AppActivity.created_at),
                desc(models.AppActivity.id),
            )
            .limit(limit)
        ).all()
    return [_event_from_row(row) for row in rows]


def _event_from_row(row: models.AppActivity) -> ActivityEvent:
    created = _parse_activity_time(row.created_at)
    if created is None:
        created = datetime.min.replace(tzinfo=UTC)
    return ActivityEvent(
        created_at=created,
        workspace_id=row.workspace_id,
        id=row.id,
        app_id=row.app_id,
        name=row.name,
        event=row.event,
        actor_user_id=row.actor_user_id,
        actor_email=row.actor_email,
        auth=row.auth,
        method=row.method,
        path=row.path,
        status=row.status,
        duration_ms=row.duration_ms,
        bytes=row.bytes,
        detail=row.detail,
        created_at_text=row.created_at,
    )


def cleanup_activity(
    database: Database,
    *,
    now: datetime | None = None,
    retention: timedelta = timedelta(days=30),
    per_workspace: int = 200000,
) -> int:
    """Apply the retention window and per-workspace cap; return rows removed."""
    if retention <= timedelta(0) or per_workspace <= 0:
        return 0
    moment = now or utcnow()
    if moment.tzinfo is None or moment.utcoffset() is None:
        moment = moment.replace(tzinfo=UTC)
    cutoff = format_activity_time(moment.astimezone(UTC) - retention)
    removed = 0
    with database.write() as session:
        expired = session.execute(
            text("DELETE FROM app_activity WHERE created_at < :cutoff"),
            {"cutoff": cutoff},
        )
        removed += max(expired.rowcount or 0, 0)
        capped = session.execute(
            text(
                "DELETE FROM app_activity WHERE id IN ("
                " SELECT id FROM ("
                "  SELECT id, ROW_NUMBER() OVER ("
                "   PARTITION BY workspace_id ORDER BY created_at DESC, id DESC"
                "  ) AS rn FROM app_activity"
                " ) WHERE rn > :cap)"
            ),
            {"cap": per_workspace},
        )
        removed += max(capped.rowcount or 0, 0)
    return removed


class ActivitySink(Protocol):
    """Non-blocking event sink consumed by app serving."""

    def record(self, event: ActivityEvent) -> None:
        """Enqueue one projected event without blocking the caller."""

    @property
    def dropped(self) -> int:
        """Return the number of events discarded since process start."""


class NullActivitySink:
    """A disabled sink that discards every event."""

    @property
    def dropped(self) -> int:
        return 0

    def record(self, event: ActivityEvent) -> None:
        """Discard one event."""

    def flush(self) -> None:
        """Perform no work."""

    def aclose(self) -> None:
        """Perform no work."""


class ActivityWriter:
    """A bounded queue and one background batched SQLite writer.

    ``record`` is safe on the request path and performs only a non-blocking
    enqueue. Start the writer from the server lifespan and close it on shutdown;
    constructing the writer does not open a thread or a connection.
    """

    def __init__(
        self,
        database: Database,
        *,
        queue_size: int = 4096,
        batch_size: int = 50,
        flush_interval: float = 1.0,
        cleanup_interval: float = 3600.0,
        retention: timedelta = timedelta(days=30),
        max_per_workspace: int = 200000,
        now=utcnow,
        logger: logging.Logger | None = None,
    ) -> None:
        self._database = database
        self._batch_size = max(batch_size, 1)
        self._flush_interval = max(flush_interval, 0.001)
        self._cleanup_interval = max(cleanup_interval, 0.001)
        self._retention = retention
        self._max_per_workspace = max_per_workspace
        self._now = now
        self._logger = logger or _LOG
        self._queue: queue.Queue[ActivityEvent] = queue.Queue(
            maxsize=max(queue_size, 1)
        )
        self._stop = threading.Event()
        self._started = threading.Lock()
        self._thread: threading.Thread | None = None
        self._closed = False
        self._counters = threading.Lock()
        self._dropped = 0
        self._queue_dropped = 0
        self._warned_drops = 0
        self._last_warn = 0.0
        self._warn_lock = threading.Lock()

    @property
    def dropped(self) -> int:
        """Return the number of events discarded since process start."""
        with self._counters:
            return self._dropped

    def record(self, event: ActivityEvent) -> None:
        """Enqueue one event without blocking or touching the database."""
        normalized = _normalize(event)
        if normalized is None:
            return
        with self._counters:
            if self._closed:
                self._dropped += 1
                return
        try:
            self._queue.put_nowait(normalized)
        except queue.Full:
            with self._counters:
                self._dropped += 1
                self._queue_dropped += 1

    def start(self) -> None:
        """Start the background writer once."""
        with self._started:
            if self._closed or (self._thread is not None and self._thread.is_alive()):
                return
            self._thread = threading.Thread(
                target=self._run, name="easley-activity", daemon=True
            )
            self._thread.start()

    def flush(self) -> None:
        """Drain queued batches on the calling thread."""
        while True:
            batch = self._collect_now()
            if not batch:
                return
            self._insert(batch)

    def aclose(self, timeout: float = 5.0) -> None:
        """Stop the writer and flush queued events within ``timeout`` seconds."""
        with self._counters:
            self._closed = True
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(max(timeout, 0.0))
        self.flush()
        self._warn_dropped()

    def _collect_now(self) -> list[ActivityEvent]:
        batch: list[ActivityEvent] = []
        while len(batch) < self._batch_size:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def _collect(self) -> list[ActivityEvent]:
        batch: list[ActivityEvent] = []
        try:
            batch.append(
                self._queue.get(timeout=min(self._flush_interval, 0.25))
            )
        except queue.Empty:
            return batch
        while len(batch) < self._batch_size:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def _run(self) -> None:
        next_cleanup = time.monotonic() + self._cleanup_interval
        self._cleanup()
        while not self._stop.is_set():
            batch = self._collect()
            if batch:
                self._insert(batch)
            self._warn_dropped()
            now = time.monotonic()
            if now >= next_cleanup:
                self._cleanup()
                next_cleanup = now + self._cleanup_interval
        self.flush()
        self._warn_dropped()

    def _insert(self, batch: list[ActivityEvent]) -> None:
        try:
            with self._database.write() as session:
                insert_activity(session, batch)
        except Exception:
            with self._counters:
                self._dropped += len(batch)
            self._logger.warning(
                "activity log flush failed; dropped=%d", len(batch)
            )

    def _cleanup(self) -> None:
        try:
            cleanup_activity(
                self._database,
                now=self._now(),
                retention=self._retention,
                per_workspace=self._max_per_workspace,
            )
        except Exception:
            self._logger.warning("activity cleanup failed")

    def _warn_dropped(self) -> None:
        with self._counters:
            total = self._queue_dropped
        if total == 0:
            return
        now = time.monotonic()
        with self._warn_lock:
            if total <= self._warned_drops or now - self._last_warn < 60:
                return
            self._last_warn = now
            self._warned_drops = total
        self._logger.warning(
            "activity log queue full; dropping events queue_size=%d dropped_total=%d",
            self._queue.maxsize,
            total,
        )


def writer_from_config(
    database: Database,
    config: Config,
    *,
    logger: logging.Logger | None = None,
) -> ActivityWriter:
    """Build the writer from the installation's activity settings."""
    return ActivityWriter(
        database,
        queue_size=config.activity_queue_size,
        retention=config.activity_retention,
        max_per_workspace=config.activity_max_events_per_workspace,
        logger=logger,
    )
