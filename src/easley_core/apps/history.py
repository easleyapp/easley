"""Exact accepted source views and read-only Git-backed app history.

Reads return the exact accepted bytes of one revision or a bounded page
of revision metadata, newest first.

The caller holds ``source:<app-id>`` for writes and for every read that must not
race a publication. Normal service reads acquire it here. Callbacks already
running inside the submission source lock pass ``source_lock_held=True`` so this
module does not open a second descriptor for the same flock.

Snapshot reads validate the files at the recorded ``snapshot_ref``.
Git-mapped revisions are read through
:class:`easley_core.source.gitstore.Store` and checked against the immutable
metadata and digest stored with the revision.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import stat
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select

from ..config import SourceSubmission, default_source_submission
from ..json_encoding import encode_json
from ..membership import is_removed
from ..source import gitstore
from ..source.locks import LockError, Manager, source_key
from ..source.manifest import parse as parse_manifest
from ..source.validate import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    File,
    digest_files,
)
from ..store import models
from ..store.database import Database
from .submissions import SubmissionError

APP_NOT_FOUND = "app_not_found"
INVALID_REQUEST = "invalid_request"
VERSION_CONFLICT = "version_conflict"
SOURCE_CHANGED = "source_changed"
STAGED_SOURCE_UNAVAILABLE = "staged_source_unavailable"
RECOVERY_REQUIRED = "recovery_required"
STAGING_UNAVAILABLE = "staging_unavailable"
LIMIT_EXCEEDED = "limit_exceeded"

_MAX_PATH_BYTES = 1024
_MAX_SEGMENT_BYTES = 255
_RESULT_ENVELOPE_OVERHEAD = 512
_SNAPSHOT_REF = re.compile(r"^snap_[0-9a-f]{32}$")
_FAIL_CLOSED_RUNTIME = frozenset({"mismatch", "unknown", "unavailable"})


class HistoryError(SubmissionError):
    """A stable, transport-neutral source-read or history outcome."""


def _fail(code: str, message: str, *, retryable: bool = False) -> HistoryError:
    return HistoryError(code, message, retryable=retryable)


def _app_not_found() -> HistoryError:
    return _fail(APP_NOT_FOUND, "That app was not found.")


def _corrupt_published() -> HistoryError:
    return _fail(
        STAGED_SOURCE_UNAVAILABLE,
        "Easley cannot read this app's accepted source. Contact your workspace "
        "operator.",
    )


def _staging_unavailable() -> HistoryError:
    return _fail(
        STAGING_UNAVAILABLE,
        "Easley is temporarily unable to stage that change. Try again shortly.",
        retryable=True,
    )


def _recovery_required(*, ahead: bool = False) -> HistoryError:
    message = "Easley is reconciling this app's source history. Try again shortly."
    if ahead:
        message = (
            "Easley found newer source history than this installation records. "
            "Operator action is required before serving or publishing this app."
        )
    return _fail(RECOVERY_REQUIRED, message, retryable=True)


@dataclass(frozen=True, slots=True)
class SourceFile:
    """One exact editable source file with slash-separated path and raw bytes."""

    path: str
    content: bytes


@dataclass(frozen=True, slots=True)
class EditableSourceView:
    """Exact editable source of one immutable app revision.

    Version 0 describes an app that has accepted no source yet; its digest and
    manifest are empty and ``files`` is empty.
    """

    app_id: str
    version: int
    digest: str
    size_bytes: int
    manifest_json: str
    files: tuple[SourceFile, ...]

    @property
    def contents(self) -> dict[str, bytes]:
        """Return the exact files keyed by path for staging or publication."""
        return {item.path: item.content for item in self.files}


@dataclass(frozen=True, slots=True)
class RevisionView:
    """One accepted source revision, without contents or provider diagnostics."""

    version: int
    commit: str
    author_email: str
    created_at: datetime
    created_at_text: str
    summary: str
    is_current: bool
    is_active: bool
    restored_from_version: int = 0

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "version": self.version,
            "commit": self.commit,
            "author_email": self.author_email,
            "created_at": self.created_at_text,
            "summary": self.summary,
            "is_current": self.is_current,
            "is_active": self.is_active,
        }
        if self.restored_from_version:
            out["restored_from_version"] = self.restored_from_version
        return out


@dataclass(frozen=True, slots=True)
class HistoryPage:
    """One bounded page of revisions newest-first."""

    revisions: tuple[RevisionView, ...]
    next_before_version: int = 0

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "revisions": [revision.as_dict() for revision in self.revisions],
        }
        if self.next_before_version:
            out["next_before_version"] = self.next_before_version
        return out


@dataclass(frozen=True, slots=True)
class _RevisionRow:
    revision: models.AppRevision
    author_email: str


def _as_git_time(value: Any) -> gitstore.GitTime:
    if isinstance(value, gitstore.GitTime):
        return value
    if isinstance(value, datetime):
        return gitstore.GitTime.from_datetime(value)
    raise ValueError("unsupported revision timestamp")


def _revision_time(value: str | None) -> gitstore.GitTime:
    if not value:
        raise ValueError("missing revision timestamp")
    return gitstore.GitTime.parse(value)


def _files_from_git(files: tuple[gitstore.GitFile, ...]) -> tuple[SourceFile, ...]:
    converted = [
        SourceFile(path=item.path, content=bytes(item.content)) for item in files
    ]
    converted.sort(key=lambda item: item.path)
    return tuple(converted)


def _validate_snapshot_path(path: str) -> None:
    if not path:
        raise _corrupt_published()
    try:
        encoded = path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _corrupt_published() from exc
    if len(encoded) > _MAX_PATH_BYTES or path.startswith("/") or path.endswith("/"):
        raise _corrupt_published()
    if "\x00" in path or posixpath.normpath(path) != path:
        raise _corrupt_published()
    for segment in path.split("/"):
        if (
            not segment
            or segment in (".", "..")
            or len(segment.encode("utf-8")) > _MAX_SEGMENT_BYTES
        ):
            raise _corrupt_published()


class HistoryService:
    """Read exact accepted source and bounded revision metadata for one store."""

    def __init__(
        self,
        database: Database,
        sources_dir: Path | str,
        *,
        git: gitstore.Store | None = None,
        limits: SourceSubmission | None = None,
        lock_root: Path | str | None = None,
        lock_timeout: float = 30.0,
    ) -> None:
        self._db = database
        self._sources = Path(sources_dir).absolute()
        self._git = git
        self._limits = (limits or default_source_submission()).with_defaults()
        root = Path(lock_root) if lock_root else self._sources.parent / "locks"
        self._locks = Manager(root)
        self._lock_timeout = lock_timeout if lock_timeout > 0 else None

    # ------------------------------------------------------------------
    # Public read views
    # ------------------------------------------------------------------

    def history(
        self,
        actor: Any,
        app_id: str,
        *,
        before_version: int = 0,
        limit: int = 0,
    ) -> HistoryPage:
        """Return one bounded newest-first page of accepted revisions.

        Reading history requires workspace source-read authority. The source
        lock plus a fresh app check prevents a concurrent publication or
        deletion from being reported as this page. A zero ``before_version``
        starts at the newest revision; a zero ``limit`` uses 50.
        """
        self._require_read_actor(actor)
        if before_version < 0:
            raise _fail(
                INVALID_REQUEST, "before_version must be nonnegative."
            )
        page_size = limit or 50
        if page_size < 1 or page_size > 100:
            raise _fail(INVALID_REQUEST, "Choose a page size from 1 to 100.")

        app = self._authorized_app(actor, app_id)
        with self._source_scope(app.id):
            app = self._authorized_app(actor, app_id)
            rows = self._list_revisions(app.id, before_version, page_size + 1)
            current = self._current_revision(app)
            self._verify_history_read(app, rows, current)
            if rows:
                app = self._authorized_app(actor, app_id)
            available = _active_available(app)
            shown = min(len(rows), page_size)
            if not self._page_fits(app, rows, available, 0, page_size):
                raise _fail(
                    LIMIT_EXCEEDED,
                    "That response is larger than the configured result budget; "
                    "request a smaller page or range.",
                )
            if not self._page_fits(app, rows, available, shown, page_size):
                shown = self._fit_page(app, rows, available, shown, page_size)
            return self._build_page(app, rows, available, shown, page_size)

    def current_editable(
        self,
        actor: Any,
        app_id: str,
        *,
        source_lock_held: bool = False,
    ) -> EditableSourceView:
        """Return the exact current editable source of one live app.

        Normal reads acquire the app source lock. A staging or publication
        callback that already holds it passes ``source_lock_held=True``.
        """
        self._require_read_actor(actor)
        app = self._authorized_app(actor, app_id)
        with self._source_scope(app.id, held=source_lock_held):
            app = self._authorized_app(actor, app_id)
            view, revision = self._read_current(app)
            self._recheck_current(actor, app.id, view, revision)
            return view

    def editable_revision(
        self,
        actor: Any,
        app_id: str,
        version: int,
        *,
        source_lock_held: bool = False,
    ) -> EditableSourceView:
        """Return the exact editable source of one earlier accepted revision.

        This is the read side of restore and incremental base compilation. It
        checks workspace membership and the app's current version before
        returning any bytes. A callback already inside the app source lock
        passes ``source_lock_held=True``.
        """
        self._require_read_actor(actor)
        if version <= 0:
            raise _fail(VERSION_CONFLICT, "That version was not found.")
        app = self._authorized_app(actor, app_id)
        with self._source_scope(app.id, held=source_lock_held):
            app = self._authorized_app(actor, app_id)
            if version > app.current_version:
                raise _fail(VERSION_CONFLICT, "That version was not found.")
            revision = self._revision_row(app.id, version)
            if revision is None:
                raise _fail(VERSION_CONFLICT, "That version was not found.")
            files = self._read_revision_files(app, revision)
            view = _view(revision, files)
            self._authorized_app(actor, app.id)
            return view

    # ------------------------------------------------------------------
    # Authority and locking
    # ------------------------------------------------------------------

    @staticmethod
    def _require_read_actor(actor: Any) -> None:
        if (
            getattr(actor, "user_id", 0) == 0
            or getattr(actor, "workspace_id", 0) == 0
            or not (
                getattr(actor, "can_read", False)
                or getattr(actor, "can_manage", False)
            )
        ):
            raise _app_not_found()

    def _authorized_app(self, actor: Any, app_id: str) -> models.App:
        with self._db.read() as session:
            app = session.get(models.App, app_id) if app_id else None
            if (
                app is None
                or app.workspace_id != actor.workspace_id
                or app.deleted_at is not None
            ):
                raise _app_not_found()
            self._verify_member(session, actor, app.workspace_id)
            return app

    @staticmethod
    def _verify_member(session: Any, actor: Any, workspace_id: int) -> None:
        user = session.get(models.User, actor.user_id)
        if (
            user is None
            or is_removed(session, user.id)
            or user.workspace_id != workspace_id
            or user.workspace_id != actor.workspace_id
        ):
            raise _app_not_found()

    def _source_scope(self, app_id: str, *, held: bool = False) -> Any:
        if held:
            return nullcontext()
        try:
            return self._locks.acquire(
                source_key(app_id), timeout=self._lock_timeout
            )
        except LockError as exc:
            raise _staging_unavailable() from exc

    # ------------------------------------------------------------------
    # Database reads
    # ------------------------------------------------------------------

    def _revision_row(
        self, app_id: str, version: int
    ) -> models.AppRevision | None:
        with self._db.read() as session:
            return session.get(models.AppRevision, (app_id, version))

    def _current_revision(self, app: models.App) -> models.AppRevision | None:
        if app.current_version <= 0:
            return None
        return self._revision_row(app.id, app.current_version)

    def _list_revisions(
        self, app_id: str, before_version: int, limit: int
    ) -> list[_RevisionRow]:
        query = (
            select(models.AppRevision, models.User.email)
            .join(models.User, models.User.id == models.AppRevision.author_id)
            .where(models.AppRevision.app_id == app_id)
        )
        if before_version > 0:
            query = query.where(models.AppRevision.version < before_version)
        query = query.order_by(models.AppRevision.version.desc()).limit(limit)
        with self._db.read() as session:
            rows = session.execute(query).all()
        return [
            _RevisionRow(revision=revision, author_email=email)
            for revision, email in rows
        ]

    # ------------------------------------------------------------------
    # Exact source reads
    # ------------------------------------------------------------------

    def _read_current(
        self, app: models.App
    ) -> tuple[EditableSourceView, models.AppRevision | None]:
        if app.current_version == 0:
            if app.digest:
                raise _corrupt_published()
            return (
                EditableSourceView(
                    app_id=app.id,
                    version=0,
                    digest="",
                    size_bytes=0,
                    manifest_json="",
                    files=(),
                ),
                None,
            )
        revision = self._revision_row(app.id, app.current_version)
        if revision is None:
            raise _fail(
                VERSION_CONFLICT,
                "The app changed since this update started. Read the current "
                "source and start a new update.",
            )
        files = self._read_revision_files(app, revision)
        return _view(revision, files), revision

    def _read_revision_files(
        self, app: models.App, revision: models.AppRevision
    ) -> tuple[SourceFile, ...]:
        if (
            revision.app_id != app.id
            or revision.version <= 0
            or not revision.digest
        ):
            raise _corrupt_published()
        if revision.source_state == "cleaned":
            raise _corrupt_published()
        self._verify_manifest(revision)

        if revision.git_commit:
            return self._read_git_revision(revision)
        files = self._read_snapshot_revision(revision)
        self._validate_inventory(revision, files)
        return files

    @staticmethod
    def _verify_manifest(revision: models.AppRevision) -> None:
        try:
            parse_manifest(revision.manifest_json)
        except Exception as exc:
            raise _corrupt_published() from exc

    def _read_git_revision(
        self, revision: models.AppRevision
    ) -> tuple[SourceFile, ...]:
        if self._git is None:
            raise _corrupt_published()
        try:
            commit, files = self._git.read(
                revision.app_id, revision.git_commit
            )
        except Exception as exc:
            raise _corrupt_published() from exc
        converted = _files_from_git(files)
        try:
            self._verify_git_revision(revision, commit)
        except HistoryError:
            raise
        except Exception as exc:
            raise _corrupt_published() from exc
        self._validate_inventory(revision, converted)
        return converted

    def _read_snapshot_revision(
        self, revision: models.AppRevision
    ) -> tuple[SourceFile, ...]:
        directory = self._snapshot_directory(
            revision.app_id, revision.snapshot_ref
        )
        files: list[SourceFile] = []
        total = 0

        def walk_error(exc: OSError) -> None:
            raise _corrupt_published() from exc

        for current, directories, names in os.walk(
            directory, followlinks=False, onerror=walk_error
        ):
            current_path = Path(current)
            for name in list(directories):
                candidate = current_path / name
                try:
                    info = os.lstat(candidate)
                except OSError as exc:
                    raise _corrupt_published() from exc
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                    raise _corrupt_published()
            for name in names:
                candidate = current_path / name
                try:
                    info = os.lstat(candidate)
                except OSError as exc:
                    raise _corrupt_published() from exc
                if not stat.S_ISREG(info.st_mode):
                    raise _corrupt_published()
                if info.st_size > MAX_FILE_BYTES:
                    raise _corrupt_published()
                relative = candidate.relative_to(directory).as_posix()
                _validate_snapshot_path(relative)
                if len(files) >= MAX_FILES:
                    raise _corrupt_published()
                try:
                    content = candidate.read_bytes()
                except OSError as exc:
                    raise _corrupt_published() from exc
                total += len(content)
                if total > MAX_TOTAL_BYTES:
                    raise _corrupt_published()
                files.append(SourceFile(path=relative, content=content))
        files.sort(key=lambda item: item.path)
        return tuple(files)

    def _snapshot_directory(self, app_id: str, snapshot_ref: str) -> Path:
        if (
            not gitstore.valid_app_id(app_id)
            or _SNAPSHOT_REF.fullmatch(snapshot_ref) is None
        ):
            raise _corrupt_published()
        try:
            sources = self._sources.resolve(strict=True)
        except OSError as exc:
            raise _corrupt_published() from exc
        candidate = sources / app_id / snapshot_ref
        try:
            app_info = os.lstat(sources / app_id)
            snapshot_info = os.lstat(candidate)
        except OSError as exc:
            raise _corrupt_published() from exc
        if (
            stat.S_ISLNK(app_info.st_mode)
            or not stat.S_ISDIR(app_info.st_mode)
            or stat.S_ISLNK(snapshot_info.st_mode)
            or not stat.S_ISDIR(snapshot_info.st_mode)
        ):
            raise _corrupt_published()
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise _corrupt_published() from exc
        if resolved != candidate or not resolved.is_relative_to(sources):
            raise _corrupt_published()
        return resolved

    @staticmethod
    def _verify_git_revision(
        revision: models.AppRevision,
        commit: gitstore.Commit,
    ) -> None:
        if commit is None:
            raise _corrupt_published()
        metadata = commit.metadata
        try:
            created = _revision_time(revision.created_at)
            recorded = _as_git_time(metadata.created_at)
        except (TypeError, ValueError) as exc:
            raise _corrupt_published() from exc
        if (
            metadata.version != revision.version
            or metadata.author_id != revision.author_id
            or metadata.digest != revision.digest
            or recorded != created
        ):
            raise _corrupt_published()
        if revision.summary and metadata.summary != revision.summary:
            raise _corrupt_published()
        if metadata.restored_from_version != revision.restored_from_version:
            raise _corrupt_published()

    @staticmethod
    def _validate_inventory(
        revision: models.AppRevision, files: tuple[SourceFile, ...]
    ) -> None:
        if len(files) > MAX_FILES:
            raise _corrupt_published()
        total = 0
        for item in files:
            if len(item.content) > MAX_FILE_BYTES:
                raise _corrupt_published()
            total += len(item.content)
            if total > MAX_TOTAL_BYTES:
                raise _corrupt_published()
        if total != revision.size_bytes:
            raise _corrupt_published()
        if digest_files(
            [File(path=item.path, content=item.content) for item in files]
        ) != revision.digest:
            raise _corrupt_published()

    # ------------------------------------------------------------------
    # Current-read rechecks
    # ------------------------------------------------------------------

    def _recheck_current(
        self,
        actor: Any,
        app_id: str,
        view: EditableSourceView,
        revision: models.AppRevision | None,
    ) -> None:
        with self._db.read() as session:
            fresh = session.get(models.App, app_id)
            if (
                fresh is None
                or fresh.deleted_at is not None
                or fresh.workspace_id != actor.workspace_id
            ):
                raise _fail(
                    SOURCE_CHANGED,
                    "The app source changed; read the current version.",
                )
            self._verify_member(session, actor, fresh.workspace_id)
            if (
                fresh.current_version != view.version
                or fresh.digest != view.digest
            ):
                raise _fail(
                    SOURCE_CHANGED,
                    "The app source changed; read the current version.",
                )
            current = (
                session.get(
                    models.AppRevision, (app_id, view.version)
                )
                if view.version > 0
                else None
            )
        if revision is None:
            if view.version != 0 or view.digest:
                raise _fail(
                    SOURCE_CHANGED,
                    "The app source changed; read the current version.",
                )
            return
        if (
            current is None
            or current.version != view.version
            or current.snapshot_ref != revision.snapshot_ref
            or current.digest != view.digest
        ):
            raise _fail(
                SOURCE_CHANGED,
                "The app source changed; read the current version.",
            )

    # ------------------------------------------------------------------
    # History verification and page construction
    # ------------------------------------------------------------------

    def _verify_history_read(
        self,
        app: models.App,
        rows: list[_RevisionRow],
        current: models.AppRevision | None,
    ) -> None:
        if self._git is None:
            if any(row.revision.git_commit for row in rows):
                raise _recovery_required(ahead=True)
            return
        for row in rows:
            if row.revision.git_commit:
                self._verify_history_commit(row.revision)
        if current is None:
            return
        if current.git_commit:
            self._verify_history_commit(current)
        else:
            return
        try:
            head = self._git.head(app.id)
        except Exception as exc:
            raise _recovery_required() from exc
        if head != current.git_commit:
            raise _recovery_required(ahead=True)

    def _verify_history_commit(self, revision: models.AppRevision) -> None:
        if self._git is None:
            raise _recovery_required(ahead=True)
        try:
            commit, files = self._git.read(
                revision.app_id, revision.git_commit
            )
            converted = _files_from_git(files)
            self._verify_git_revision(revision, commit)
            self._validate_inventory(revision, converted)
        except Exception as exc:
            raise _recovery_required() from exc

    def _page_fits(
        self,
        app: models.App,
        rows: list[_RevisionRow],
        available: bool,
        count: int,
        limit: int,
    ) -> bool:
        page = self._build_page(app, rows, available, count, limit)
        return self._result_size(encode_json(page.as_dict())) <= (
            self._limits.tool_result_bytes
        )

    def _fit_page(
        self,
        app: models.App,
        rows: list[_RevisionRow],
        available: bool,
        want: int,
        limit: int,
    ) -> int:
        low, high = 0, want
        while low < high:
            middle = (low + high + 1) // 2
            if self._page_fits(app, rows, available, middle, limit):
                low = middle
            else:
                high = middle - 1
        if low == 0:
            raise _fail(
                LIMIT_EXCEEDED,
                "A single item is larger than the configured result budget.",
            )
        return low

    def _build_page(
        self,
        app: models.App,
        rows: list[_RevisionRow],
        available: bool,
        count: int,
        limit: int,
    ) -> HistoryPage:
        shown = min(count, limit)
        revisions: list[RevisionView] = []
        for row in rows[:shown]:
            revision = row.revision
            try:
                created = _revision_time(revision.created_at)
            except (TypeError, ValueError) as exc:
                raise _corrupt_published() from exc
            revisions.append(
                RevisionView(
                    version=revision.version,
                    commit=revision.git_commit,
                    author_email=row.author_email,
                    created_at=created.to_datetime(),
                    created_at_text=created.rfc3339(),
                    summary=revision.summary
                    or f"Version {revision.version}",
                    is_current=(
                        revision.version == app.current_version
                        and revision.digest == app.digest
                    ),
                    is_active=(
                        available
                        and revision.version == app.active_version
                        and revision.digest == app.active_digest
                    ),
                    restored_from_version=revision.restored_from_version,
                )
            )
        next_before = 0
        if shown < len(rows) and shown > 0:
            next_before = rows[shown - 1].revision.version
        return HistoryPage(tuple(revisions), next_before)

    @staticmethod
    def _result_size(raw: str) -> int:
        envelope = encode_json(
            {"text": raw, "structuredContent": json.loads(raw)}
        )
        return len(envelope.encode("utf-8")) + _RESULT_ENVELOPE_OVERHEAD


def _view(
    revision: models.AppRevision, files: tuple[SourceFile, ...]
) -> EditableSourceView:
    return EditableSourceView(
        app_id=revision.app_id,
        version=revision.version,
        digest=revision.digest,
        size_bytes=revision.size_bytes,
        manifest_json=revision.manifest_json,
        files=files,
    )


def _active_available(app: models.App) -> bool:
    """Report whether the recorded active release is the verified live one."""
    if app.deleted_at is not None:
        return False
    if app.desired != "running" or app.state != "running":
        return False
    if app.runtime_outcome in _FAIL_CLOSED_RUNTIME:
        return False
    if app.active_version <= 0 or not app.active_digest or app.port <= 0:
        return False
    if app.active_version > app.current_version:
        return False
    return True


__all__ = [
    "APP_NOT_FOUND",
    "EditableSourceView",
    "HistoryError",
    "HistoryPage",
    "HistoryService",
    "INVALID_REQUEST",
    "LIMIT_EXCEEDED",
    "RECOVERY_REQUIRED",
    "RevisionView",
    "SOURCE_CHANGED",
    "STAGED_SOURCE_UNAVAILABLE",
    "STAGING_UNAVAILABLE",
    "SourceFile",
    "VERSION_CONFLICT",
]
