"""Durable app-source publication acceptance and crash recovery.

Publication accepts one already-validated source inventory, stages the exact
bytes outside the app tree, records a durable intent before the source rename,
and commits the revision, snapshot ownership, receipt, cleanup task and optional
deployment request in one transaction. A duplicate request replays the original
receipt. ``PublicationService.reconcile`` resolves interrupted publications
from the journal.

The module performs no provider work. It queues an ``app_operations`` row with
kind ``deploy`` only when the app is not stopped; a stopped app still accepts
source. Git history is an optional adapter because the native store is owned by
the source lane. Without that adapter, a journaled commit still fails closed
during recovery rather than being replaced by a new commit.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, cast

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session

from easley_core.audit import AuditSource, record_history
from easley_core.membership import is_removed
from easley_core.source import gitstore
from easley_core.source.validate import File as SourceFile
from easley_core.source.validate import ValidatedSource
from easley_core.store import models
from easley_core.store.database import Database

from .submissions import (
    SubmissionActor,
    SubmissionError,
    SubmissionService,
    _SubmissionLocks,
    _TreeMeta,
    _UploadMeta,
)

if TYPE_CHECKING:
    from easley_core.config import SourceSubmission

PUBLICATION_CONTRACT_VERSION = 1

SOURCE_OUTCOME_ACCEPTED = "accepted"

STATE_OPEN = "open"
STATE_FINALIZING = "finalizing"
STATE_PUBLISHED = "published"
STATE_RECOVERY_REQUIRED = "recovery_required"
STATE_FAILED = "failed"
STATE_CONFLICTED = "conflicted"

_ACTIVE_STATES = frozenset({"initializing", STATE_OPEN})
_UNRESOLVED_STATES = frozenset({STATE_FINALIZING, STATE_RECOVERY_REQUIRED})
_RESOLVED_STATES = frozenset(
    {STATE_PUBLISHED, "cancelled", "expired", STATE_CONFLICTED, STATE_FAILED}
)

SNAPSHOT_PENDING = "pending"
SNAPSHOT_COMMITTED = "committed"
SNAPSHOT_ABANDONED = "abandoned"

JOURNAL_PREPARED = "prepared"
JOURNAL_RENAMED = "renamed"
JOURNAL_COMMITTED = "committed"
JOURNAL_ABANDONED = "abandoned"

METHOD_PUBLISH = "publish"

NOT_CREATOR = "not_creator"
APP_NOT_FOUND = "app_not_found"
VERSION_CONFLICT = "version_conflict"
REVISION_CONFLICT = "submission_revision_conflict"
REQUEST_ID_REUSED = "request_id_reused"
OPERATION_EXPIRED = "operation_expired"
OPERATION_NOT_FOUND = "operation_not_found"
FILE_INCOMPLETE = "file_incomplete"
LIMIT_EXCEEDED = "limit_exceeded"
INVALID_REQUEST = "invalid_request"
STAGING_UNAVAILABLE = "staging_unavailable"
VALIDATION_FAILED = "validation_failed"
APP_DELETING = "app_deleting"
PUBLICATION_PENDING = "publication_pending"
ALREADY_PUBLISHED = "already_published"
RECOVERY_REQUIRED = "recovery_required"
STAGED_SOURCE_UNAVAILABLE = "staged_source_unavailable"

_DEFAULT_OPERATION_TTL = timedelta(hours=168)
_DEFAULT_MAX_RECEIPTS = 20_000
_MAX_REQUEST_ID = 128
_MAX_PATH_BYTES = 1024
_MAX_SEGMENT_BYTES = 255
_MANAGED_FILES = frozenset({"Procfile", "app.json", "CHECKS", ".env"})
_MANAGED_DIRS = frozenset(
    {".git", "node_modules", "data", ".cache", "__pycache__", ".venv", "vendor"}
)
_MANAGED_SUFFIXES = (".db", ".sqlite", ".sqlite3")
_PERMANENT_AUTHORITY_CODES = frozenset(
    {VERSION_CONFLICT, NOT_CREATOR, APP_DELETING, OPERATION_EXPIRED}
)

_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:[.,](\d+))?(Z|[+-]\d{2}:\d{2})$"
)


class PublicationError(SubmissionError):
    """A stable, transport-neutral publication outcome."""


def _fail(code: str, message: str, *, retryable: bool = False) -> PublicationError:
    return PublicationError(code, message, retryable=retryable)


def _pending() -> PublicationError:
    return _fail(
        PUBLICATION_PENDING,
        "Easley is finishing this publication. Poll its result.",
        retryable=True,
    )


def _recovery() -> PublicationError:
    return _fail(
        RECOVERY_REQUIRED,
        "Easley is verifying this app's source. Poll this submission's result.",
        retryable=True,
    )


def _staging() -> PublicationError:
    return _fail(
        STAGING_UNAVAILABLE,
        "Easley is temporarily unable to stage that change. Try again shortly.",
        retryable=True,
    )


def _internal() -> PublicationError:
    return _fail(
        "internal_error",
        "Easley could not complete this request. Try again, or contact your "
        "workspace operator if it continues.",
        retryable=True,
    )


@dataclass(frozen=True, slots=True)
class GitMetadata:
    """Immutable metadata recorded with one app-source commit."""

    version: int
    author_id: int
    created_at: datetime | gitstore.GitTime
    digest: str
    summary: str
    submission_id: str
    restored_from_version: int = 0


@dataclass(frozen=True, slots=True)
class GitCommit:
    """One readable commit and the exact files it recorded."""

    commit: str
    parent: str
    files: tuple[SourceFile, ...]
    metadata: GitMetadata


class GitHistory(Protocol):
    """Adapter for the native app Git store.

    ``create`` must be idempotent for the same metadata and return the commit
    ID. ``read`` must return the recorded files or raise; recovery never
    substitutes a newly created commit for a journaled one. ``accept`` advances
    ``refs/heads/main`` with compare-and-set after the SQLite acceptance commits.
    """

    def ensure(self, app_id: str) -> None: ...

    def create(
        self,
        app_id: str,
        parent: str,
        files: Sequence[SourceFile],
        metadata: GitMetadata,
    ) -> str: ...

    def read(self, app_id: str, commit: str) -> GitCommit: ...

    def accept(self, app_id: str, expected: str, commit: str) -> None: ...

    def head(self, app_id: str) -> str: ...


class _NativeGitHistory:
    """Adapt ``source.gitstore.Store`` to the publication Git protocol."""

    def __init__(self, store: gitstore.Store) -> None:
        self._store = store

    def ensure(self, app_id: str) -> None:
        self._store.ensure(app_id)

    def create(
        self,
        app_id: str,
        parent: str,
        files: Sequence[SourceFile],
        metadata: GitMetadata,
    ) -> str:
        self._store.ensure(app_id)
        return self._store.create(
            app_id,
            parent,
            tuple(
                gitstore.GitFile(path=item.path, content=item.content)
                for item in files
            ),
            gitstore.Metadata(
                version=metadata.version,
                author_id=metadata.author_id,
                created_at=_as_git_time(metadata.created_at),
                digest=metadata.digest,
                summary=metadata.summary,
                submission_id=metadata.submission_id,
                restored_from_version=metadata.restored_from_version,
            ),
        )

    def read(self, app_id: str, commit: str) -> GitCommit:
        parsed, files = self._store.read(app_id, commit)
        return GitCommit(
            commit=parsed.id,
            parent=parsed.parent,
            files=tuple(
                SourceFile(path=item.path, content=item.content)
                for item in files
            ),
            metadata=GitMetadata(
                version=parsed.metadata.version,
                author_id=parsed.metadata.author_id,
                created_at=parsed.metadata.created_at,
                digest=parsed.metadata.digest,
                summary=parsed.metadata.summary,
                submission_id=parsed.metadata.submission_id,
                restored_from_version=parsed.metadata.restored_from_version,
            ),
        )

    def accept(self, app_id: str, expected: str, commit: str) -> None:
        self._store.accept(app_id, expected, commit)

    def head(self, app_id: str) -> str:
        return self._store.head(app_id)


class StagedSourceAssembler(Protocol):
    """Read an operation's complete staged source for recovery.

    The assembler is only needed for journals that predate a recorded candidate
    digest. Normal recovery proves the destination bytes against that digest.
    """

    def __call__(self, operation: models.SubmissionOperation) -> ValidatedSource | None: ...


@dataclass(frozen=True, slots=True)
class PublicationEvidence:
    """Conservative integrity evidence recorded on an acceptance receipt."""

    transfer_completeness: Mapping[str, Any] = field(
        default_factory=lambda: {
            "state": "incomplete",
            "basis": "supplied_inventory",
        }
    )
    original_file_integrity: Mapping[str, Any] = field(
        default_factory=lambda: {
            "state": "not_checked",
            "comparison_basis": "none",
        }
    )
    app_preservation: Mapping[str, Any] = field(
        default_factory=lambda: {"state": "not_checked"}
    )

    def as_dict(self) -> dict[str, Any]:
        return {
            "transfer_completeness": dict(self.transfer_completeness),
            "original_file_integrity": dict(self.original_file_integrity),
            "app_preservation": dict(self.app_preservation),
        }


@dataclass(frozen=True, slots=True)
class PublishRequest:
    """One idempotent publication attempt."""

    operation_id: str
    expected_revision: int
    request_id: str
    restored_from_version: int = 0


@dataclass(frozen=True, slots=True)
class PublishResult:
    """The accepted source revision and deployment decision."""

    contract_version: int
    operation_id: str
    app_id: str
    version: int
    replayed: bool
    source_outcome: str
    deployment_requested: bool
    deployment_operation_id: int = 0
    evidence: PublicationEvidence = field(default_factory=PublicationEvidence)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "contract_version": self.contract_version,
            "submission_id": self.operation_id,
            "app_id": self.app_id,
            "version": self.version,
            "replayed": self.replayed,
            "source_outcome": self.source_outcome,
            "deployment_requested": self.deployment_requested,
        }
        if self.deployment_operation_id:
            out["deployment_operation_id"] = self.deployment_operation_id
        out.update(self.evidence.as_dict())
        return out


@dataclass(frozen=True, slots=True)
class ReconcileReport:
    """One reconciliation pass over unresolved publications."""

    resolved: tuple[str, ...] = ()
    deferred: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(slots=True)
class PublicationSeams:
    """Test and crash-injection points around durable publication steps."""

    after_rename: Callable[[str], None] | None = None
    before_commit: Callable[[str], None] | None = None


@dataclass(frozen=True, slots=True)
class PublicationLimits:
    """Publication-specific bounds derived from source-submission settings."""

    operation_ttl: timedelta = _DEFAULT_OPERATION_TTL
    max_receipts: int = _DEFAULT_MAX_RECEIPTS
    reconcile_base: timedelta = timedelta(seconds=30)

    @classmethod
    def from_source_limits(cls, limits: "SourceSubmission") -> "PublicationLimits":
        configured = limits.with_defaults()
        configured.validate()
        return cls(
            operation_ttl=configured.operation_ttl,
            max_receipts=configured.max_mutations,
        )


@dataclass(frozen=True, slots=True)
class _Outcome:
    version: int
    deployment_operation_id: int
    deployment_requested: bool
    replayed: bool
    evidence: PublicationEvidence


class _Reject(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _CandidateCollision(Exception):
    """A filesystem entry at an owned candidate path is not ours to adopt."""


class _CandidateCorrupt(Exception):
    """Accepted bytes do not match the recorded candidate digest."""


class _JournaledGitMismatch(Exception):
    """A recorded Git candidate no longer matches its publication intent."""


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Expected an aware timestamp")
    return value.astimezone(UTC)


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _stamp(value: datetime) -> str:
    value = _utc(value)
    prefix = value.isoformat(timespec="seconds").removesuffix("+00:00")
    if value.microsecond:
        return f"{prefix}.{value.microsecond:06d}".rstrip("0") + "Z"
    return prefix + "Z"


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    match = _TS_RE.fullmatch(value)
    if match is None:
        return None
    try:
        year, month, day, hour, minute, second = (
            int(match.group(index)) for index in range(1, 7)
        )
        fraction = (match.group(7) or "")[:6].ljust(6, "0")
        moment = datetime(
            year,
            month,
            day,
            hour,
            minute,
            second,
            int(fraction),
            tzinfo=UTC,
        )
    except ValueError:
        return None
    offset = match.group(8)
    if offset != "Z":
        sign = 1 if offset[0] == "+" else -1
        moment -= sign * timedelta(
            hours=int(offset[1:3]), minutes=int(offset[4:6])
        )
    return moment


def _same_instant(left: datetime, right: datetime) -> bool:
    return _stamp(left) == _stamp(right)


def _as_git_time(value: datetime | gitstore.GitTime) -> gitstore.GitTime:
    if isinstance(value, gitstore.GitTime):
        return value
    return gitstore.GitTime.from_datetime(value)


def _git_time(value: str | None) -> gitstore.GitTime | None:
    if not value:
        return None
    try:
        return gitstore.GitTime.parse(value)
    except ValueError:
        return None


def _git_key(value: datetime | gitstore.GitTime) -> str:
    return _as_git_time(value).rfc3339()


_SNAPSHOT_REF = re.compile(r"^snap_[0-9a-f]{32}$")
_SOURCE_STATES = frozenset({"available", "cleaned"})


def _valid_snapshot_ref(value: str) -> bool:
    return _SNAPSHOT_REF.fullmatch(value) is not None


def _hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _source_digest(files: Iterable[SourceFile]) -> str:
    """Hash an editable inventory with sorted paths and explicit lengths."""
    digest = hashlib.sha256()
    for item in sorted(files, key=lambda entry: entry.path):
        encoded = item.path.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
        digest.update(len(item.content).to_bytes(8, "big"))
        digest.update(item.content)
    return digest.hexdigest()


def _validate_request_id(value: str) -> None:
    if not 1 <= len(value) <= _MAX_REQUEST_ID:
        raise _fail(INVALID_REQUEST, "request_id must be 1 to 128 printable characters.")
    if any(ord(char) < 0x20 or ord(char) > 0x7E for char in value):
        raise _fail(INVALID_REQUEST, "request_id must be printable ASCII.")


def _publish_fingerprint(operation_id: str, revision: int) -> str:
    return _hash_token(f"publish\x00{operation_id}\x00{revision}")


def _validate_path(path: str) -> None:
    if not path or len(path.encode("utf-8")) > _MAX_PATH_BYTES:
        raise _fail(INVALID_REQUEST, "Invalid file path in a change.")
    if path.startswith("/") or path.endswith("/"):
        raise _fail(INVALID_REQUEST, "Invalid file path in a change.")
    if "\\" in path or "\x00" in path or os.path.normpath(path) != path:
        raise _fail(INVALID_REQUEST, "Invalid file path in a change.")
    for segment in path.split("/"):
        if (
            not segment
            or segment in (".", "..")
            or len(segment.encode("utf-8")) > _MAX_SEGMENT_BYTES
        ):
            raise _fail(INVALID_REQUEST, "Invalid file path in a change.")


def _managed_source_path(path: str) -> bool:
    if path in _MANAGED_FILES:
        return True
    parts = path.split("/")
    if any(part in _MANAGED_DIRS for part in parts[:-1]):
        return True
    return path.endswith(_MANAGED_SUFFIXES)


def _manifest_json(source: ValidatedSource) -> str:
    manifest = source.manifest
    document: dict[str, Any] = {"runtime": {}}
    if manifest.runtime.port:
        document["runtime"]["port"] = manifest.runtime.port
    if manifest.runtime.health_path:
        document["runtime"]["healthPath"] = manifest.runtime.health_path
    if manifest.secrets:
        document["secrets"] = list(manifest.secrets)
    if manifest.outbound_hosts:
        document["outboundHosts"] = list(manifest.outbound_hosts)
    return json.dumps(document, separators=(",", ":"))


def _valid_manifest(raw: str) -> bool:
    if not raw or not raw.strip().startswith("{"):
        return False
    try:
        return isinstance(json.loads(raw), dict)
    except (ValueError, TypeError):
        return False


def _operation_ttl(operation: models.SubmissionOperation) -> timedelta:
    if operation.receipt_ttl_nanos and operation.receipt_ttl_nanos > 0:
        return timedelta(microseconds=operation.receipt_ttl_nanos / 1_000)
    return _DEFAULT_OPERATION_TTL


def _receipt_deadline(
    operation: models.SubmissionOperation,
) -> datetime | None:
    terminal = _parse_time(operation.terminal_at)
    if operation.state not in _RESOLVED_STATES or terminal is None:
        return None
    return terminal + _operation_ttl(operation)


def _receipts_expired(
    operation: models.SubmissionOperation, now: datetime
) -> bool:
    deadline = _receipt_deadline(operation)
    return deadline is not None and now >= deadline


def _submission_expired(
    operation: models.SubmissionOperation, now: datetime
) -> bool:
    idle = _parse_time(operation.idle_expires_at)
    absolute = _parse_time(operation.absolute_expires_at)
    return (idle is not None and now >= idle) or (
        absolute is not None and now >= absolute
    )


def _retained(
    operation: models.SubmissionOperation,
    receipt: models.SubmissionReceipt,
    now: datetime,
) -> bool:
    if operation.state in _ACTIVE_STATES or operation.state in _UNRESOLVED_STATES:
        return True
    deadline = _receipt_deadline(operation)
    if deadline is not None:
        return now < deadline
    expires = _parse_time(receipt.expires_at)
    return expires is None or now < expires


def _error_from_receipt(
    operation: models.SubmissionOperation,
    receipt: models.SubmissionReceipt,
) -> PublicationError:
    code = receipt.error_code or VALIDATION_FAILED
    reason = ""
    try:
        document = json.loads(receipt.result_metadata)
        if isinstance(document, dict):
            reason = str(document.get("reason", ""))
    except (ValueError, TypeError):
        pass
    if reason == "filename_collision":
        message = (
            "Easley cannot store two files whose names it treats as the same on "
            "this server. This is an Easley storage limitation; contact your "
            "workspace operator for help. No source was published."
        )
    else:
        message = _safe_message(code)
    return PublicationError(
        code, message, operation_id=operation.id, revision=receipt.revision
    )


def _safe_message(code: str) -> str:
    return {
        NOT_CREATOR: "Only the app creator can change its source.",
        APP_NOT_FOUND: "That app was not found.",
        VERSION_CONFLICT: (
            "The app changed since this update started. Read the current source "
            "and start a new update."
        ),
        REVISION_CONFLICT: (
            "This submission changed since your last call. Inspect it and retry "
            "with the current revision."
        ),
        REQUEST_ID_REUSED: (
            "That request ID was already used with different input. Use a new "
            "request ID."
        ),
        OPERATION_EXPIRED: "That submission expired. Start a new submission.",
        OPERATION_NOT_FOUND: "That submission was not found.",
        FILE_INCOMPLETE: "This submission is missing files. Finish the transfer first.",
        LIMIT_EXCEEDED: "That call exceeds a configured limit. Divide it into smaller calls.",
        INVALID_REQUEST: "That submission call was not valid for the current state.",
        STAGING_UNAVAILABLE: (
            "Easley is temporarily unable to stage that change. Try again shortly."
        ),
        VALIDATION_FAILED: (
            "The source did not pass Easley validation. Inspect this submission for details."
        ),
        APP_DELETING: "That app is being deleted.",
        PUBLICATION_PENDING: "Easley is finishing this publication. Poll its result.",
        ALREADY_PUBLISHED: "That submission was already published.",
        RECOVERY_REQUIRED: (
            "Easley is reconciling this app's source. Poll this submission's result."
        ),
    }.get(
        code,
        "Easley could not complete this request. Try again, or contact your "
        "workspace operator if it continues.",
    )


def _reject_error(code: str, operation_id: str = "") -> PublicationError:
    retryable = code in {PUBLICATION_PENDING, STAGING_UNAVAILABLE, RECOVERY_REQUIRED, "internal_error"}
    return PublicationError(
        code, _safe_message(code), retryable=retryable, operation_id=operation_id
    )


# ----------------------------------------------------------------------
# Filesystem primitives
# ----------------------------------------------------------------------


def _sync_dir(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except OSError:
        raise
    try:
        os.fsync(descriptor)
    except OSError:
        # Some filesystems do not support directory fsync.
        pass
    finally:
        os.close(descriptor)


def _sync_tree(root: Path) -> None:
    directories = [root]
    for current, entries, _ in os.walk(root):
        for name in entries:
            candidate = Path(current) / name
            try:
                info = os.lstat(candidate)
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                directories.append(candidate)
    for directory in reversed(directories):
        _sync_dir(directory)


def _write_file(path: Path, content: bytes) -> None:
    descriptor = os.open(
        path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(descriptor)


def _walk_regular(root: Path) -> list[tuple[str, Path]]:
    """Return slash-relative regular files; reject links and special entries."""
    found: list[tuple[str, Path]] = []
    for current, directories, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in list(directories):
            candidate = current_path / name
            try:
                info = os.lstat(candidate)
            except OSError as exc:
                raise _CandidateCorrupt() from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise _CandidateCorrupt()
        for name in names:
            candidate = current_path / name
            try:
                info = os.lstat(candidate)
            except OSError as exc:
                raise _CandidateCorrupt() from exc
            if not stat.S_ISREG(info.st_mode):
                raise _CandidateCorrupt()
            relative = candidate.relative_to(root).as_posix()
            found.append((relative, candidate))
    return found


def _read_dir_files(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for relative, path in _walk_regular(root):
        try:
            files[relative] = path.read_bytes()
        except OSError as exc:
            raise _CandidateCorrupt() from exc
    return files


def _dir_digest(root: Path) -> str:
    values = _read_dir_files(root)
    ordered = [
        SourceFile(path=path, content=content)
        for path, content in sorted(values.items())
    ]
    return _source_digest(ordered)


def _real_dir_presence(path: Path) -> bool:
    """Return True only for a real directory; symlinks and files fail closed."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        raise
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise _fail(RECOVERY_REQUIRED, _safe_message(RECOVERY_REQUIRED), retryable=True)
    return True


def _remove_real_dir(path: Path) -> bool:
    if not path:
        return True
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return True
    try:
        shutil.rmtree(path)
    except OSError:
        return False
    return True


# ----------------------------------------------------------------------
# Service
# ----------------------------------------------------------------------


class PublicationService:
    """Accept and recover app source revisions against the core store."""

    def __init__(
        self,
        database: Database,
        sources_dir: Path | str,
        *,
        git: GitHistory | None = None,
        limits: PublicationLimits | None = None,
        now: Callable[[], datetime] | None = None,
        snapshot_ref: Callable[[], str] | None = None,
        source_assembler: Callable[[models.SubmissionOperation], ValidatedSource]
        | None = None,
        seams: PublicationSeams | None = None,
        lock_root: Path | str | None = None,
        lock_timeout: float = 30.0,
    ) -> None:
        self._db = database
        self._sources = Path(sources_dir)
        self._sources.mkdir(mode=0o755, parents=True, exist_ok=True)
        self._sources_real = self._sources.resolve()
        self._git = (
            _NativeGitHistory(git)
            if isinstance(git, gitstore.Store)
            else git
        )
        self._limits = limits or PublicationLimits()
        self._now = now or _now_utc
        self._new_ref = snapshot_ref or (
            lambda: "snap_" + secrets.token_hex(16)
        )
        self._source_assembler = source_assembler
        self._seams = seams or PublicationSeams()
        root = Path(lock_root) if lock_root else self._sources.parent / "locks"
        self._locks = _SubmissionLocks(root, timeout=lock_timeout)

    # ------------------------------------------------------------------
    # Public entry points
    # ------------------------------------------------------------------

    def publish(
        self,
        actor: SubmissionActor,
        request: PublishRequest,
        source: ValidatedSource | None = None,
    ) -> PublishResult:
        """Accept one validated source inventory as the next app revision.

        The caller must pass the operation's exact accepted bytes. A duplicate
        request ID replays the stored receipt before any filesystem work.
        """
        self._require_actor(actor)
        _validate_request_id(request.request_id)
        if request.expected_revision < 0:
            raise _fail(INVALID_REQUEST, "A nonnegative submission_revision is required.")
        now = _utc(self._now())
        request_hash = _hash_token(request.request_id)
        fingerprint = _publish_fingerprint(
            request.operation_id, request.expected_revision
        )

        operation = self._load(actor, request.operation_id, now)
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._load(actor, request.operation_id, now)
            receipt = self._receipt(operation, request_hash)
            if receipt is not None:
                if receipt.fingerprint != fingerprint:
                    raise _fail(
                        REQUEST_ID_REUSED, _safe_message(REQUEST_ID_REUSED)
                    )
                if _retained(operation, receipt, now):
                    if not receipt.success:
                        raise _error_from_receipt(operation, receipt)
                    outcome = self._outcome_from_receipt(operation, receipt)
                    self._finalize_accepted_git(
                        operation.app_id, outcome.version
                    )
                    if outcome.version:
                        self._set_journal_state(
                            operation.id,
                            JOURNAL_COMMITTED,
                            outcome.version,
                            now,
                        )
                    return self._result(operation, outcome)
            if operation.state == STATE_FINALIZING:
                raise _pending()
            if operation.state == STATE_RECOVERY_REQUIRED:
                raise _recovery()
            if operation.state == STATE_PUBLISHED:
                raise _fail(
                    ALREADY_PUBLISHED,
                    "That submission was already published.",
                )
            if operation.state != STATE_OPEN:
                raise _fail(
                    INVALID_REQUEST,
                    "This submission is no longer open for publication.",
                )
            if _submission_expired(operation, now):
                raise _fail(
                    OPERATION_EXPIRED, "This submission expired."
                )
            if request.expected_revision != operation.revision:
                raise self._reject(
                    operation,
                    actor,
                    request_hash,
                    fingerprint,
                    REVISION_CONFLICT,
                    now,
                )
            with self._db.read() as session:
                self._check_authority(
                    session, operation, actor, payload=True, now=now
                )
            self._check_fence(operation, now)
            if (
                self._limits.max_receipts > 0
                and operation.receipt_count >= self._limits.max_receipts
            ):
                raise _fail(
                    LIMIT_EXCEEDED,
                    "This submission reached its receipt limit. Start a new submission.",
                )

            assembled = (
                source
                if source is not None
                else self._assemble_operation(operation)
            )
            canonical, digest, size_bytes, manifest_json = self._assemble(
                assembled
            )

            app = self._app(operation.app_id)
            summary = self._summary(operation, request)
            git_commit = self._create_commit(
                operation, app, canonical, summary, request.restored_from_version, now
            )

            snapshot_ref, candidate, candidate_lock = self._stage_candidate(
                canonical
            )
            candidate_registered = False
            try:
                self._begin_intent(
                    operation,
                    app,
                    snapshot_ref,
                    digest,
                    manifest_json,
                    git_commit,
                    request_hash,
                    fingerprint,
                    request,
                    summary,
                    now,
                    audit_source=actor.audit_source,
                )
                candidate_registered = True
            except _Reject as exc:
                if not candidate_registered:
                    _remove_real_dir(candidate)
                raise _reject_error(exc.code, operation.id) from exc
            except Exception as exc:
                landed, resolved = self._intent_landed(
                    operation, snapshot_ref
                )
                if not landed and resolved:
                    _remove_real_dir(candidate)
                if not resolved or landed:
                    raise _pending() from exc
                raise _staging() from exc
            finally:
                if candidate_lock is not None:
                    self._locks.release(candidate_lock)
                    candidate_lock = None

            destination = self._sources / operation.app_id / snapshot_ref
            try:
                self._rename_candidate(candidate, destination)
            except OSError as exc:
                self._abandon(operation.id, snapshot_ref, destination, now)
                raise _staging() from exc

            self._set_journal_state(operation.id, JOURNAL_RENAMED, 0, now)
            if self._seams.after_rename is not None:
                self._seams.after_rename(operation.id)
            if self._seams.before_commit is not None:
                self._seams.before_commit(operation.id)

            try:
                outcome = self._submit(
                    operation,
                    actor,
                    request_hash,
                    fingerprint,
                    snapshot_ref,
                    digest,
                    size_bytes,
                    manifest_json,
                    git_commit,
                    summary,
                    request.restored_from_version,
                    now,
                )
            except _Reject as exc:
                self._abandon(operation.id, snapshot_ref, destination, now)
                raise _reject_error(exc.code, operation.id) from exc
            except Exception as exc:
                fresh = self._fresh(operation.id)
                if fresh is not None and fresh.state == STATE_PUBLISHED:
                    receipt = self._receipt(fresh, request_hash)
                    if receipt is not None and receipt.success:
                        resolved = self._outcome_from_receipt(fresh, receipt)
                        self._finalize_accepted_git(
                            fresh.app_id, resolved.version
                        )
                        self._set_journal_state(
                            operation.id,
                            JOURNAL_COMMITTED,
                            resolved.version,
                            now,
                        )
                        return self._result(fresh, resolved)
                raise _pending() from exc

            self._finalize_accepted_git(operation.app_id, outcome.version)
            self._set_journal_state(
                operation.id, JOURNAL_COMMITTED, outcome.version, now
            )
            return self._result(operation, outcome)

    def reconcile(self) -> ReconcileReport:
        """Resolve every publication left finalizing or awaiting recovery."""
        now = _utc(self._now())
        resolved: list[str] = []
        deferred: list[str] = []
        errors: list[str] = []
        for operation_id in self._unresolved_ids():
            operation = self._fresh(operation_id)
            journal = self._journal(operation_id)
            if operation is None or not self._needs_resolution(
                operation, journal
            ):
                continue
            if journal is not None:
                due = _parse_time(journal.next_due_at)
                if due is not None and now < due:
                    deferred.append(operation_id)
                    continue
            scope = self._locks.try_operation_locks(operation.app_id, operation.id)
            if scope is None:
                deferred.append(operation_id)
                continue
            try:
                fresh = self._fresh(operation_id)
                if fresh is None or not self._needs_resolution(
                    fresh, self._journal(operation_id)
                ):
                    continue
                self._resolve(fresh, now)
                resolved.append(operation_id)
            except PublicationError as exc:
                self._schedule_retry(operation_id, now)
                errors.append(f"{operation_id}:{exc.code}")
            except Exception:
                self._schedule_retry(operation_id, now)
                errors.append(f"{operation_id}:internal_error")
            finally:
                scope.release()
        return ReconcileReport(tuple(resolved), tuple(deferred), tuple(errors))

    def recover(self, operation_id: str) -> ReconcileReport:
        """Resolve one submission by ID; other unresolved work is left alone."""
        now = _utc(self._now())
        operation = self._fresh(operation_id)
        if operation is None or not self._needs_resolution(
            operation, self._journal(operation_id)
        ):
            return ReconcileReport()
        scope = self._locks.try_operation_locks(operation.app_id, operation.id)
        if scope is None:
            return ReconcileReport(deferred=(operation_id,))
        try:
            self._resolve(operation, now)
            return ReconcileReport(resolved=(operation_id,))
        except PublicationError as exc:
            self._schedule_retry(operation_id, now)
            return ReconcileReport(deferred=(operation_id,), errors=(exc.code,))
        finally:
            scope.release()

    def verified_snapshot(self, revision: models.AppRevision) -> Path:
        """Return the confined source directory for one accepted revision.

        The check uses the revision's recorded app, snapshot, digest, size,
        manifest and Git identity. It never treats the accepted Git branch or
        the app's mutable current pointer as evidence for a different revision.
        """
        if revision is None:
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )
        app_id = revision.app_id
        snapshot_ref = revision.snapshot_ref
        if (
            not gitstore.valid_app_id(app_id)
            or not _valid_snapshot_ref(snapshot_ref)
            or revision.version <= 0
            or revision.source_state not in _SOURCE_STATES
        ):
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )
        snapshot = self._snapshot(snapshot_ref)
        if (
            snapshot is None
            or snapshot.state != SNAPSHOT_COMMITTED
            or snapshot.app_id != app_id
            or snapshot.version != revision.version
            or snapshot.relative_dir != f"{app_id}/{snapshot_ref}"
        ):
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )
        if not _valid_manifest(revision.manifest_json):
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )
        directory = self._confined_snapshot_path(snapshot.relative_dir)
        try:
            values = _read_dir_files(directory)
        except (_CandidateCorrupt, OSError) as exc:
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            ) from exc
        files = tuple(
            SourceFile(path=path, content=values[path])
            for path in sorted(values)
        )
        if _source_digest(files) != revision.digest:
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )
        if sum(len(item.content) for item in files) != revision.size_bytes:
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )
        if revision.git_commit:
            self._verify_revision_git(revision, files)
        return directory

    # ------------------------------------------------------------------
    # Assembly and staging
    # ------------------------------------------------------------------

    def _assemble_operation(
        self, operation: models.SubmissionOperation
    ) -> ValidatedSource:
        """Read the operation's staged source while the joint locks are held."""
        if self._source_assembler is None:
            raise _fail(
                STAGING_UNAVAILABLE,
                "Easley could not read this submission's staged source. Retry "
                "shortly.",
            )
        try:
            return self._source_assembler(operation)
        except PublicationError:
            raise
        except SubmissionError as exc:
            raise PublicationError(
                exc.code,
                exc.message,
                retryable=exc.retryable,
                operation_id=exc.operation_id,
                outcome=exc.outcome,
                revision=exc.revision,
            ) from exc
        except Exception as exc:
            raise _staging() from exc

    def _assemble(
        self, source: ValidatedSource
    ) -> tuple[tuple[SourceFile, ...], str, int, str]:
        canonical: dict[str, SourceFile] = {}
        total = 0
        for item in source.files:
            _validate_path(item.path)
            if _managed_source_path(item.path):
                raise _fail(
                    VALIDATION_FAILED,
                    "Deployment configuration is managed by Easley and cannot be submitted.",
                )
            if item.path in canonical:
                raise _fail(VALIDATION_FAILED, "Duplicate file path.")
            canonical[item.path] = SourceFile(
                path=item.path, content=bytes(item.content), binary=item.binary
            )
            total += len(item.content)
        if not canonical:
            raise _fail(VALIDATION_FAILED, "The source did not pass Easley validation.")
        files = tuple(canonical[path] for path in sorted(canonical))
        digest = _source_digest(files)
        if source.digest and source.digest != digest:
            raise _fail(
                VALIDATION_FAILED,
                "The validated source digest does not match its bytes.",
            )
        if source.total_bytes and source.total_bytes != total:
            raise _fail(
                VALIDATION_FAILED,
                "The validated source total does not match its bytes.",
            )
        return files, digest, total, _manifest_json(source)

    def _stage_candidate(
        self, files: tuple[SourceFile, ...]
    ) -> tuple[str, Path, int | None]:
        """Create an exclusive candidate and keep its lock through registration."""
        root = self._sources / ".publish"
        try:
            root.mkdir(mode=0o755, parents=True, exist_ok=True)
        except OSError as exc:
            raise _staging() from exc
        for _ in range(3):
            reference = self._new_ref()
            candidate = root / reference
            lock = self._locks.acquire(f"candidate:{reference}")
            try:
                candidate.mkdir(mode=0o755)
            except FileExistsError:
                self._locks.release(lock)
                continue
            except OSError as exc:
                self._locks.release(lock)
                raise _staging() from exc
            try:
                self._write_candidate(candidate, files)
            except _CandidateCollision:
                _remove_real_dir(candidate)
                self._locks.release(lock)
                raise _fail(
                    VALIDATION_FAILED,
                    "Easley cannot store two files whose names it treats as "
                    "the same on this server. No source was published.",
                )
            except _CandidateCorrupt:
                _remove_real_dir(candidate)
                self._locks.release(lock)
                raise _fail(
                    VALIDATION_FAILED,
                    "Easley could not store this source exactly. No source was published.",
                )
            except OSError as exc:
                _remove_real_dir(candidate)
                self._locks.release(lock)
                raise _staging() from exc
            return reference, candidate, lock
        raise _staging()

    def _write_candidate(
        self, candidate: Path, files: tuple[SourceFile, ...]
    ) -> None:
        expected = {item.path for item in files}
        for item in files:
            destination = candidate / item.path
            try:
                destination.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
                _write_file(destination, item.content)
            except FileExistsError as exc:
                raise _CandidateCollision() from exc
        found = {relative for relative, _ in _walk_regular(candidate)}
        if found != expected:
            raise _CandidateCollision()
        _sync_dir(candidate)

    def _rename_candidate(self, candidate: Path, destination: Path) -> None:
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        if destination.exists() or destination.is_symlink():
            raise OSError("destination already exists")
        os.rename(candidate, destination)
        _sync_dir(destination.parent)
        _sync_dir(self._sources / ".publish")
        _sync_dir(self._sources)

    # ------------------------------------------------------------------
    # Store transactions
    # ------------------------------------------------------------------

    def _begin_intent(
        self,
        operation: models.SubmissionOperation,
        app: models.App,
        snapshot_ref: str,
        digest: str,
        manifest_json: str,
        git_commit: str,
        request_hash: str,
        fingerprint: str,
        request: PublishRequest,
        summary: str,
        now: datetime,
        *,
        audit_source: AuditSource,
    ) -> None:
        relative_dir = f"{operation.app_id}/{snapshot_ref}"
        with self._db.write() as session:
            current = session.get(models.SubmissionOperation, operation.id)
            if current is None:
                raise _Reject(OPERATION_NOT_FOUND)
            if current.app_id != operation.app_id:
                raise _Reject(VERSION_CONFLICT)
            actor_user = session.get(models.User, operation.actor_id)
            if (
                actor_user is None
                or actor_user.workspace_id != operation.workspace_id
                or is_removed(session, actor_user.id)
            ):
                raise _Reject(NOT_CREATOR)
            target_app = session.get(models.App, operation.app_id)
            if target_app is None or target_app.deleted_at is not None:
                raise _Reject(VERSION_CONFLICT)
            if current.state != STATE_OPEN:
                raise _Reject(PUBLICATION_PENDING)
            if request.expected_revision != current.revision:
                raise _Reject(REVISION_CONFLICT)
            journal = session.get(models.PublicationJournal, operation.id)
            if journal is not None and journal.state != JOURNAL_ABANDONED:
                raise _Reject(PUBLICATION_PENDING)
            occupied = session.scalar(
                select(func.count())
                .select_from(models.SnapshotOwnership)
                .where(
                    or_(
                        models.SnapshotOwnership.snapshot_ref == snapshot_ref,
                        models.SnapshotOwnership.relative_dir == relative_dir,
                    )
                )
            )
            if occupied:
                raise _Reject(STAGING_UNAVAILABLE)
            session.add(
                models.SnapshotOwnership(
                    snapshot_ref=snapshot_ref,
                    app_id=operation.app_id,
                    version=0,
                    relative_dir=relative_dir,
                    state=SNAPSHOT_PENDING,
                    operation_id=operation.id,
                    created_at=_stamp(now),
                    updated_at=_stamp(now),
                )
            )
            if journal is None:
                session.add(
                    models.PublicationJournal(
                        operation_id=operation.id,
                        app_id=operation.app_id,
                        base_version=operation.base_version,
                        new_version=0,
                        snapshot_ref=snapshot_ref,
                        relative_dir=relative_dir,
                        candidate_digest=digest,
                        manifest_json=manifest_json,
                        state=JOURNAL_PREPARED,
                        request_hash=request_hash,
                        request_fingerprint=fingerprint,
                        reconcile_attempts=0,
                        next_due_at=None,
                        created_at=_stamp(now),
                        updated_at=_stamp(now),
                        git_commit=git_commit,
                        summary=summary,
                        restored_from_version=request.restored_from_version,
                    )
                )
            else:
                journal.app_id = operation.app_id
                journal.base_version = operation.base_version
                journal.new_version = 0
                journal.snapshot_ref = snapshot_ref
                journal.relative_dir = relative_dir
                journal.candidate_digest = digest
                journal.manifest_json = manifest_json
                journal.state = JOURNAL_PREPARED
                journal.request_hash = request_hash
                journal.request_fingerprint = fingerprint
                journal.reconcile_attempts = 0
                journal.next_due_at = None
                journal.updated_at = _stamp(now)
                journal.git_commit = git_commit
                journal.summary = summary
                journal.restored_from_version = request.restored_from_version
            changed = session.execute(
                update(models.SubmissionOperation)
                .where(
                    models.SubmissionOperation.id == operation.id,
                    models.SubmissionOperation.state == STATE_OPEN,
                    models.SubmissionOperation.revision == current.revision,
                )
                .values(
                    state=STATE_FINALIZING, updated_at=_stamp(now),
                    # Private submission metadata travels with the journal during recovery.
                    validation_metadata=json.dumps({"audit_source": audit_source}),
                )
            )
            if changed.rowcount != 1:
                raise _Reject(PUBLICATION_PENDING)

    def _submit(
        self,
        operation: models.SubmissionOperation,
        actor: SubmissionActor,
        request_hash: str,
        fingerprint: str,
        snapshot_ref: str,
        digest: str,
        size_bytes: int,
        manifest_json: str,
        git_commit: str,
        summary: str,
        restored_from_version: int,
        now: datetime,
    ) -> _Outcome:
        relative_dir = f"{operation.app_id}/{snapshot_ref}"
        with self._db.write() as session:
            current = session.get(models.SubmissionOperation, operation.id)
            if current is None:
                raise _Reject(OPERATION_NOT_FOUND)
            self._check_authority(
                session, current, actor, payload=False, now=now
            )
            if request_hash and _receipts_expired(current, now):
                raise _Reject(OPERATION_EXPIRED)
            if request_hash:
                receipt = session.get(
                    models.SubmissionReceipt,
                    (current.id, METHOD_PUBLISH, request_hash),
                )
                if receipt is not None:
                    if receipt.fingerprint != fingerprint:
                        raise _Reject(REQUEST_ID_REUSED)
                    return self._outcome_from_receipt(current, receipt)
            if current.state == STATE_PUBLISHED:
                raise _Reject(ALREADY_PUBLISHED)
            if current.state not in (STATE_OPEN, STATE_FINALIZING):
                raise _Reject(INVALID_REQUEST)
            if current.revision != operation.revision:
                raise _Reject(REVISION_CONFLICT)
            self._check_authority(
                session, current, actor, payload=True, now=now
            )
            fenced = session.scalar(
                select(func.count())
                .select_from(models.SubmissionOperation)
                .where(
                    models.SubmissionOperation.app_id == current.app_id,
                    models.SubmissionOperation.id != current.id,
                    models.SubmissionOperation.state.in_(
                        (STATE_FINALIZING, STATE_RECOVERY_REQUIRED)
                    ),
                )
            )
            if fenced:
                raise _Reject(PUBLICATION_PENDING)
            app = session.get(models.App, current.app_id)
            if app is None or app.workspace_id != current.workspace_id:
                raise _Reject(VERSION_CONFLICT)
            if app.deleted_at is not None:
                raise _Reject(VERSION_CONFLICT)
            if app.creator_id != actor.user_id and not app.team_editing:
                raise _Reject(NOT_CREATOR)
            if app.current_version != current.base_version:
                raise _Reject(VERSION_CONFLICT)
            self._publish_gate(app)
            if relative_dir != f"{current.app_id}/{snapshot_ref}":
                raise _Reject(INVALID_REQUEST)
            if not _valid_manifest(manifest_json):
                raise _Reject(VALIDATION_FAILED)
            journal = session.get(models.PublicationJournal, current.id)
            if journal is not None:
                if (
                    journal.manifest_json != manifest_json
                    or journal.candidate_digest != digest
                    or journal.git_commit != git_commit
                    or journal.restored_from_version != restored_from_version
                    or (
                        journal.summary
                        and journal.summary != summary
                    )
                ):
                    raise _Reject(RECOVERY_REQUIRED)
                if summary == "":
                    summary = journal.summary or self._default_summary(
                        current.base_version
                    )
            version = session.scalar(
                select(func.coalesce(func.max(models.AppRevision.version), 0) + 1)
                .where(models.AppRevision.app_id == current.app_id)
            )
            created_at = (
                journal.created_at if journal is not None else _stamp(now)
            )
            session.add(
                models.AppRevision(
                    app_id=current.app_id,
                    version=version,
                    author_id=actor.user_id,
                    digest=digest,
                    size_bytes=size_bytes,
                    manifest_json=manifest_json,
                    snapshot_ref=snapshot_ref,
                    source_state="available",
                    cleaned_at=None,
                    created_at=created_at,
                    git_commit=git_commit,
                    summary=summary,
                    restored_from_version=restored_from_version,
                )
            )
            action = "app_source_restored" if restored_from_version else "app_source_published"
            detail = f"{current.app_id}, version {version}"
            if restored_from_version:
                detail += f" from version {restored_from_version}"
            updated = session.execute(
                update(models.App)
                .where(
                    models.App.id == current.app_id,
                    models.App.current_version == app.current_version,
                )
                .values(
                    current_version=version,
                    digest=digest,
                    updated_at=_stamp(now),
                )
            )
            if updated.rowcount != 1:
                raise _Reject(VERSION_CONFLICT)
            committed = session.execute(
                update(models.SnapshotOwnership)
                .where(
                    models.SnapshotOwnership.snapshot_ref == snapshot_ref,
                    models.SnapshotOwnership.app_id == current.app_id,
                    models.SnapshotOwnership.relative_dir == relative_dir,
                    models.SnapshotOwnership.operation_id == current.id,
                    models.SnapshotOwnership.state == SNAPSHOT_PENDING,
                )
                .values(
                    version=version,
                    state=SNAPSHOT_COMMITTED,
                    updated_at=_stamp(now),
                )
            )
            if committed.rowcount != 1:
                raise _Reject(STAGING_UNAVAILABLE)
            deployment_requested = app.desired != "stopped"
            activated = session.execute(
                update(models.SubmissionOperation)
                .where(models.SubmissionOperation.id == current.id)
                .values(
                    state=STATE_PUBLISHED,
                    reserved_bytes=0,
                    reserved_objects=0,
                    payload_cleanup="pending",
                    cleanup_reason="published",
                    cleanup_due_at=_stamp(now),
                    terminal_at=_stamp(now),
                    updated_at=_stamp(now),
                )
            )
            if activated.rowcount != 1:
                raise _Reject(PUBLICATION_PENDING)
            tree = _TreeMeta.parse(current.tree_metadata)
            if (
                request_hash
                and self._limits.max_receipts > 0
                and current.receipt_count >= self._limits.max_receipts
            ):
                raise _Reject(LIMIT_EXCEEDED)
            deployment_operation_id = 0
            if deployment_requested:
                row = models.AppOperation(
                    app_id=current.app_id,
                    workspace_id=current.workspace_id,
                    actor_id=actor.user_id,
                    kind="deploy",
                    source_version=version,
                    control_revision=app.control_revision,
                    state="queued",
                    stage="queued",
                    detail="",
                    logs="",
                    stages="[]",
                    request_hash="",
                    request_fingerprint="",
                    request_created_at=None,
                    submission_id=current.id,
                    result_metadata="",
                    created_at=_stamp(now),
                    started_at=None,
                    updated_at=_stamp(now),
                    finished_at=None,
                )
                session.add(row)
                session.flush()
                deployment_operation_id = row.id
            record_history(
                session, app.workspace_id, actor.user_id, action, now,
                detail=detail, source=actor.audit_source, app_id=current.app_id,
                source_version=version, restored_from_version=restored_from_version or None,
                operation_id=deployment_operation_id or None,
            )
            deadline = now + _operation_ttl(current)
            evidence = PublicationEvidence(**SubmissionService._inspection_evidence(
                tree, _UploadMeta.parse(current.upload_metadata),
            ))
            metadata = {
                "code": "published",
                "version": version,
                "app_id": current.app_id,
                "deployment_requested": deployment_requested,
                "editable_digest": digest,
                **evidence.as_dict(),
            }
            if deployment_operation_id:
                metadata["deployment_operation_id"] = deployment_operation_id
            if request_hash:
                session.add(
                    models.SubmissionReceipt(
                        operation_id=current.id,
                        method=METHOD_PUBLISH,
                        request_hash=request_hash,
                        fingerprint=fingerprint,
                        success=1,
                        error_code="",
                        revision=current.revision,
                        result_metadata=json.dumps(metadata, separators=(",", ":")),
                        created_at=_stamp(now),
                        expires_at=_stamp(deadline),
                    )
                )
                session.execute(
                    update(models.SubmissionOperation)
                    .where(models.SubmissionOperation.id == current.id)
                    .values(
                        receipt_count=models.SubmissionOperation.receipt_count + 1,
                        updated_at=_stamp(now),
                    )
                )
            session.execute(
                update(models.SubmissionReceipt)
                .where(models.SubmissionReceipt.operation_id == current.id)
                .values(expires_at=_stamp(deadline))
            )
            session.add(
                models.SubmissionCleanupTask(
                    operation_id=current.id,
                    app_id=current.app_id,
                    payload_ref=current.id,
                    state="pending",
                    reason="published",
                    attempts=0,
                    reclaim_bytes=current.occupied_bytes,
                    reclaim_objects=current.occupied_objects,
                    next_due_at=_stamp(now),
                    created_at=_stamp(now),
                    updated_at=_stamp(now),
                    finished_at=None,
                )
            )
        return _Outcome(
            version=version,
            deployment_operation_id=deployment_operation_id,
            deployment_requested=deployment_requested,
            replayed=False,
            evidence=evidence,
        )

    # ------------------------------------------------------------------
    # Recovery
    # ------------------------------------------------------------------

    def _resolve(
        self, operation: models.SubmissionOperation, now: datetime
    ) -> None:
        journal = self._journal(operation.id)
        committed: models.SnapshotOwnership | None = None
        if journal is not None:
            snapshot = self._snapshot(journal.snapshot_ref)
            if snapshot is not None and snapshot.state == SNAPSHOT_COMMITTED:
                committed = snapshot
        else:
            committed = self._committed_snapshot(operation)

        if operation.state == STATE_RECOVERY_REQUIRED:
            handled, error = self._confirm_recovered(
                operation, journal, now
            )
            if handled:
                if error is not None:
                    raise error
                return
            if committed is not None:
                raise _recovery()
            if journal is None:
                raise _recovery()
            self._resolve_non_acceptance(operation, journal, now)
            return
        if operation.state == STATE_PUBLISHED or committed is not None:
            version = committed.version if committed is not None else 0
            if version == 0:
                app = self._app(operation.app_id)
                version = app.current_version if app is not None else 0
            self._finalize_committed(operation, journal, version, now)
            return
        if journal is None:
            raise _recovery()
        self._resolve_non_acceptance(operation, journal, now)

    def _confirm_recovered(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal | None,
        now: datetime,
    ) -> tuple[bool, PublicationError | None]:
        if journal is None:
            return False, None
        snapshot = self._snapshot(journal.snapshot_ref)
        if snapshot is None:
            return False, None
        if (
            snapshot.state != SNAPSHOT_COMMITTED
            or snapshot.version <= 0
            or snapshot.app_id != operation.app_id
            or snapshot.operation_id != operation.id
            or snapshot.relative_dir != journal.relative_dir
        ):
            return False, None
        destination = self._sources / snapshot.relative_dir
        if not self._readable_real_dir(destination):
            return True, _recovery()
        if journal.git_commit:
            try:
                self._verify_journaled_git(operation, journal, destination, now)
            except _JournaledGitMismatch:
                return True, _recovery()
        self._finalize_committed(operation, journal, snapshot.version, now)
        return True, None

    def _finalize_committed(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal | None,
        version: int,
        now: datetime,
    ) -> None:
        # Advance the accepted branch only after SQLite acceptance, and only
        # once the specific revision's recorded Git identity is durable. A
        # failure leaves the journal uncommitted so the reconciler retries.
        self._finalize_accepted_git(operation.app_id, version)
        if journal is not None:
            self._set_journal_state(
                operation.id, JOURNAL_COMMITTED, version, now
            )

    def _resolve_non_acceptance(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal,
        now: datetime,
    ) -> None:
        destination = self._sources / journal.relative_dir
        candidate = self._sources / ".publish" / journal.snapshot_ref
        try:
            destination_real = _real_dir_presence(destination)
            candidate_real = _real_dir_presence(candidate)
        except PublicationError:
            raise
        except OSError as exc:
            raise _recovery() from exc

        snapshot = self._snapshot(journal.snapshot_ref)
        owned = (
            snapshot is not None
            and snapshot.state == SNAPSHOT_PENDING
            and snapshot.app_id == operation.app_id
            and snapshot.operation_id == operation.id
            and snapshot.relative_dir == journal.relative_dir
        )
        if not destination_real and not candidate_real:
            self._quarantine_failed(operation, journal, False, now)
            return
        if not owned:
            raise _recovery()
        actor = SubmissionActor(
            workspace_id=operation.workspace_id,
            user_id=operation.actor_id,
        )
        try:
            with self._db.read() as session:
                self._check_authority(
                    session, operation, actor, payload=True, now=now
                )
        except PublicationError as exc:
            if exc.code in _PERMANENT_AUTHORITY_CODES:
                self._quarantine_conflict(operation, journal, now)
                return
            raise
        if not destination_real:
            self._finish_rename(candidate, destination)
        self._complete_recorded_intent(operation, journal, destination, now)

    @staticmethod
    def _recorded_audit_source(operation: models.SubmissionOperation) -> AuditSource:
        try:
            metadata = json.loads(operation.validation_metadata)
        except (ValueError, RecursionError):
            return "unknown"
        value = metadata.get("audit_source") if isinstance(metadata, dict) else None
        if value in ("api", "mcp", "dashboard"):
            return cast(AuditSource, value)
        return "unknown"

    def _complete_recorded_intent(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal,
        destination: Path,
        now: datetime,
    ) -> None:
        if (
            not journal.snapshot_ref
            or not _valid_manifest(journal.manifest_json)
        ):
            raise _recovery()
        expected_files: dict[str, bytes] | None = None
        if self._source_assembler is not None:
            assembled = self._assemble_operation(operation)
            canonical, digest, _, manifest_json = self._assemble(assembled)
            if journal.candidate_digest and digest != journal.candidate_digest:
                self._quarantine_failed(operation, journal, True, now)
                return
            if manifest_json != journal.manifest_json:
                self._quarantine_failed(operation, journal, True, now)
                return
            expected_files = {
                item.path: bytes(item.content) for item in canonical
            }
        elif not journal.candidate_digest:
            raise _recovery()
        try:
            actual_files = _read_dir_files(destination)
        except _CandidateCorrupt:
            self._quarantine_failed(operation, journal, True, now)
            return
        except OSError as exc:
            raise _recovery() from exc
        if expected_files is not None:
            if actual_files != expected_files:
                self._quarantine_failed(operation, journal, True, now)
                return
        elif _source_digest(
            SourceFile(path=path, content=content)
            for path, content in sorted(actual_files.items())
        ) != journal.candidate_digest:
            self._quarantine_failed(operation, journal, True, now)
            return
        _sync_dir(destination.parent)
        _sync_dir(self._sources)
        if _real_dir_presence(self._sources / ".publish" / journal.snapshot_ref):
            _sync_dir(self._sources / ".publish")

        git_commit = journal.git_commit
        if self._git is not None:
            if git_commit:
                try:
                    self._verify_journaled_git(
                        operation, journal, destination, now
                    )
                except _JournaledGitMismatch:
                    raise _recovery() from None
            else:
                git_commit = self._create_recovery_commit(
                    operation, journal, destination
                )
        elif git_commit:
            # A recorded commit without its store cannot be verified.
            raise _recovery()
        summary = journal.summary or self._default_summary(operation.base_version)
        try:
            outcome = self._submit(
                operation,
                SubmissionActor(
                    workspace_id=operation.workspace_id,
                    user_id=operation.actor_id,
                    audit_source=self._recorded_audit_source(operation),
                ),
                journal.request_hash,
                journal.request_fingerprint,
                journal.snapshot_ref,
                journal.candidate_digest,
                self._dir_size(destination),
                journal.manifest_json,
                git_commit,
                summary,
                journal.restored_from_version,
                now,
            )
        except _Reject as exc:
            if exc.code in {
                VERSION_CONFLICT,
                NOT_CREATOR,
                APP_DELETING,
                OPERATION_EXPIRED,
                REVISION_CONFLICT,
                INVALID_REQUEST,
                ALREADY_PUBLISHED,
                REQUEST_ID_REUSED,
            }:
                self._quarantine_failed(operation, journal, True, now)
                return
            raise _pending() from exc
        self._finalize_accepted_git(operation.app_id, outcome.version)
        self._set_journal_state(
            operation.id, JOURNAL_COMMITTED, outcome.version, now
        )

    def _quarantine_failed(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal | None,
        remove_destination: bool,
        now: datetime,
    ) -> None:
        if not self._reclaim(operation, journal, remove_destination, now):
            raise _recovery()
        if journal is not None:
            self._set_journal_state(
                operation.id, JOURNAL_ABANDONED, 0, now
            )
        self._terminate(operation, STATE_FAILED, "publication_not_accepted", now)

    def _quarantine_conflict(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal | None,
        now: datetime,
    ) -> None:
        if not self._reclaim(operation, journal, True, now):
            raise _recovery()
        if journal is not None:
            self._set_journal_state(
                operation.id, JOURNAL_ABANDONED, 0, now
            )
        self._terminate(operation, STATE_CONFLICTED, "authority_changed", now)

    def _abandon(
        self,
        operation_id: str,
        snapshot_ref: str,
        destination: Path,
        now: datetime,
    ) -> None:
        operation = self._fresh(operation_id)
        journal = self._journal(operation_id)
        snapshot = self._snapshot(snapshot_ref)
        if snapshot is not None and snapshot.state == SNAPSHOT_COMMITTED:
            if operation is not None:
                self._terminate(
                    operation, STATE_FAILED, "publication_failed", now
                )
            return
        _remove_real_dir(self._sources / ".publish" / snapshot_ref)
        _remove_real_dir(destination)
        if snapshot is not None and snapshot.state == SNAPSHOT_PENDING:
            self._abandon_snapshot(snapshot_ref, now)
        if journal is not None:
            self._set_journal_state(
                operation_id, JOURNAL_ABANDONED, 0, now
            )
        if operation is not None:
            self._terminate(
                operation, STATE_FAILED, "publication_failed", now
            )

    def _reclaim(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal | None,
        remove_destination: bool,
        now: datetime,
    ) -> bool:
        if journal is None or not journal.snapshot_ref:
            return True
        snapshot = self._snapshot(journal.snapshot_ref)
        if snapshot is not None and snapshot.state == SNAPSHOT_COMMITTED:
            return True
        candidate_ok = _remove_real_dir(
            self._sources / ".publish" / journal.snapshot_ref
        )
        destination_ok = True
        if remove_destination:
            destination_ok = _remove_real_dir(
                self._sources / journal.relative_dir
            )
        if not candidate_ok or not destination_ok:
            return False
        if snapshot is not None and snapshot.state == SNAPSHOT_PENDING:
            self._abandon_snapshot(journal.snapshot_ref, now)
        return True

    # ------------------------------------------------------------------
    # Receipts, authority and store helpers
    # ------------------------------------------------------------------

    def _require_actor(self, actor: SubmissionActor) -> None:
        if (
            not actor.can_manage
            or actor.workspace_id == 0
            or actor.user_id == 0
        ):
            raise _fail(NOT_CREATOR, "Missing caller authority.")

    def _load(
        self,
        actor: SubmissionActor,
        operation_id: str,
        now: datetime,
    ) -> models.SubmissionOperation:
        with self._db.read() as session:
            operation = session.get(models.SubmissionOperation, operation_id)
            if operation is None:
                raise _fail(
                    OPERATION_NOT_FOUND, "That submission was not found."
                )
            self._check_authority(
                session, operation, actor, payload=False, now=now
            )
            return operation

    def _check_authority(
        self,
        session: Session,
        operation: models.SubmissionOperation,
        actor: SubmissionActor,
        *,
        payload: bool,
        now: datetime,
    ) -> None:
        if (
            operation.workspace_id != actor.workspace_id
            or operation.actor_id != actor.user_id
        ):
            raise _fail(
                OPERATION_NOT_FOUND, "That submission was not found."
            )
        user = session.get(models.User, actor.user_id)
        if user is None:
            raise _fail(
                OPERATION_NOT_FOUND, "That submission was not found."
            )
        if user.workspace_id != operation.workspace_id or is_removed(session, user.id):
            raise _fail(NOT_CREATOR, _safe_message(NOT_CREATOR))
        if not payload:
            return
        if _submission_expired(operation, now):
            raise _fail(OPERATION_EXPIRED, _safe_message(OPERATION_EXPIRED))
        app = session.get(models.App, operation.app_id)
        if (
            app is None
            or app.workspace_id != operation.workspace_id
            or app.deleted_at is not None
        ):
            raise _fail(VERSION_CONFLICT, _safe_message(VERSION_CONFLICT))
        if app.creator_id != actor.user_id and not app.team_editing:
            raise _fail(NOT_CREATOR, _safe_message(NOT_CREATOR))
        if operation.base_version != app.current_version:
            raise _fail(VERSION_CONFLICT, _safe_message(VERSION_CONFLICT))
        self._publish_gate(app)

    def _publish_gate(self, app: models.App) -> None:
        if app.desired == "deleted" or app.deleted_at is not None:
            raise _fail(APP_DELETING, _safe_message(APP_DELETING))
        if app.state in ("starting", "stopping", "deleting"):
            raise _pending()

    def _check_fence(
        self, operation: models.SubmissionOperation, now: datetime
    ) -> None:
        with self._db.read() as session:
            fenced = session.scalar(
                select(func.count())
                .select_from(models.SubmissionOperation)
                .where(
                    models.SubmissionOperation.app_id == operation.app_id,
                    models.SubmissionOperation.id != operation.id,
                    models.SubmissionOperation.state.in_(
                        (STATE_FINALIZING, STATE_RECOVERY_REQUIRED)
                    ),
                )
            )
        if fenced:
            raise _pending()

    def _receipt(
        self, operation: models.SubmissionOperation, request_hash: str
    ) -> models.SubmissionReceipt | None:
        if not request_hash:
            return None
        with self._db.read() as session:
            return session.get(
                models.SubmissionReceipt,
                (operation.id, METHOD_PUBLISH, request_hash),
            )

    def _reject(
        self,
        operation: models.SubmissionOperation,
        actor: SubmissionActor,
        request_hash: str,
        fingerprint: str,
        code: str,
        now: datetime,
    ) -> PublicationError:
        with self._db.write() as session:
            current = session.get(models.SubmissionOperation, operation.id)
            if current is None:
                raise _fail(
                    OPERATION_NOT_FOUND, "That submission was not found."
                )
            self._check_authority(
                session, current, actor, payload=False, now=now
            )
            existing = session.get(
                models.SubmissionReceipt,
                (current.id, METHOD_PUBLISH, request_hash),
            )
            if existing is not None:
                if existing.fingerprint != fingerprint:
                    raise _fail(
                        REQUEST_ID_REUSED, _safe_message(REQUEST_ID_REUSED)
                    )
                raise _error_from_receipt(current, existing)
            if (
                self._limits.max_receipts > 0
                and current.receipt_count >= self._limits.max_receipts
            ):
                raise _fail(
                    LIMIT_EXCEEDED, _safe_message(LIMIT_EXCEEDED)
                )
            deadline = now + _operation_ttl(current)
            session.add(
                models.SubmissionReceipt(
                    operation_id=current.id,
                    method=METHOD_PUBLISH,
                    request_hash=request_hash,
                    fingerprint=fingerprint,
                    success=0,
                    error_code=code,
                    revision=current.revision,
                    result_metadata=json.dumps(
                        {"code": code}, separators=(",", ":")
                    ),
                    created_at=_stamp(now),
                    expires_at=_stamp(deadline),
                )
            )
            session.execute(
                update(models.SubmissionOperation)
                .where(models.SubmissionOperation.id == current.id)
                .values(
                    receipt_count=models.SubmissionOperation.receipt_count + 1,
                    updated_at=_stamp(now),
                )
            )
        return _fail(code, _safe_message(code), operation_id=operation.id)

    def _result_from_receipt(
        self,
        operation: models.SubmissionOperation,
        receipt: models.SubmissionReceipt,
    ) -> PublishResult:
        return self._result(operation, self._outcome_from_receipt(operation, receipt))

    def _outcome_from_receipt(
        self,
        operation: models.SubmissionOperation,
        receipt: models.SubmissionReceipt,
    ) -> _Outcome:
        document: dict[str, Any] = {}
        try:
            parsed = json.loads(receipt.result_metadata)
            if isinstance(parsed, dict):
                document = parsed
        except (ValueError, TypeError):
            pass
        evidence = PublicationEvidence(
            transfer_completeness=document.get(
                "transfer_completeness",
                PublicationEvidence().transfer_completeness,
            ),
            original_file_integrity=document.get(
                "original_file_integrity",
                PublicationEvidence().original_file_integrity,
            ),
            app_preservation=document.get(
                "app_preservation",
                PublicationEvidence().app_preservation,
            ),
        )
        return _Outcome(
            version=int(document.get("version", 0) or 0),
            deployment_operation_id=int(
                document.get("deployment_operation_id", 0) or 0
            ),
            deployment_requested=bool(
                document.get("deployment_requested", False)
            ),
            replayed=True,
            evidence=evidence,
        )

    def _result(
        self, operation: models.SubmissionOperation, outcome: _Outcome
    ) -> PublishResult:
        return PublishResult(
            contract_version=PUBLICATION_CONTRACT_VERSION,
            operation_id=operation.id,
            app_id=operation.app_id,
            version=outcome.version,
            replayed=outcome.replayed,
            source_outcome=SOURCE_OUTCOME_ACCEPTED,
            deployment_requested=outcome.deployment_requested,
            deployment_operation_id=outcome.deployment_operation_id,
            evidence=outcome.evidence,
        )

    def _app(self, app_id: str) -> models.App | None:
        with self._db.read() as session:
            return session.get(models.App, app_id)

    def _fresh(
        self, operation_id: str
    ) -> models.SubmissionOperation | None:
        with self._db.read() as session:
            return session.get(models.SubmissionOperation, operation_id)

    def _journal(
        self, operation_id: str
    ) -> models.PublicationJournal | None:
        with self._db.read() as session:
            return session.get(models.PublicationJournal, operation_id)

    def _snapshot(
        self, snapshot_ref: str
    ) -> models.SnapshotOwnership | None:
        with self._db.read() as session:
            return session.get(models.SnapshotOwnership, snapshot_ref)

    def _committed_snapshot(
        self, operation: models.SubmissionOperation
    ) -> models.SnapshotOwnership | None:
        with self._db.read() as session:
            rows = session.scalars(
                select(models.SnapshotOwnership)
                .where(
                    models.SnapshotOwnership.app_id == operation.app_id,
                    models.SnapshotOwnership.operation_id == operation.id,
                )
                .order_by(models.SnapshotOwnership.created_at)
            )
            for row in rows:
                if row.state == SNAPSHOT_COMMITTED:
                    return row
        return None

    def _needs_resolution(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal | None,
    ) -> bool:
        if operation.state in _UNRESOLVED_STATES:
            return True
        return (
            operation.state == STATE_PUBLISHED
            and journal is not None
            and journal.state != JOURNAL_COMMITTED
        )

    def _unresolved_ids(self) -> tuple[str, ...]:
        with self._db.read() as session:
            return tuple(
                session.scalars(
                    select(models.SubmissionOperation.id)
                    .outerjoin(
                        models.PublicationJournal,
                        models.PublicationJournal.operation_id
                        == models.SubmissionOperation.id,
                    )
                    .where(
                        or_(
                            models.SubmissionOperation.state.in_(
                                (STATE_FINALIZING, STATE_RECOVERY_REQUIRED)
                            ),
                            and_(
                                models.SubmissionOperation.state
                                == STATE_PUBLISHED,
                                models.PublicationJournal.state.is_not(None),
                                models.PublicationJournal.state
                                != JOURNAL_COMMITTED,
                            ),
                        )
                    )
                    .order_by(models.SubmissionOperation.id)
                )
            )

    def _set_journal_state(
        self,
        operation_id: str,
        state: str,
        version: int,
        now: datetime,
    ) -> None:
        with self._db.write() as session:
            session.execute(
                update(models.PublicationJournal)
                .where(models.PublicationJournal.operation_id == operation_id)
                .values(
                    state=state,
                    new_version=version,
                    updated_at=_stamp(now),
                )
            )

    def _set_journal_git(
        self,
        operation_id: str,
        commit: str,
        summary: str,
        restored_from_version: int,
    ) -> None:
        with self._db.write() as session:
            session.execute(
                update(models.PublicationJournal)
                .where(models.PublicationJournal.operation_id == operation_id)
                .values(
                    git_commit=commit,
                    summary=summary,
                    restored_from_version=restored_from_version,
                )
            )

    def _abandon_snapshot(self, snapshot_ref: str, now: datetime) -> None:
        with self._db.write() as session:
            session.execute(
                update(models.SnapshotOwnership)
                .where(
                    models.SnapshotOwnership.snapshot_ref == snapshot_ref,
                    models.SnapshotOwnership.state == SNAPSHOT_PENDING,
                )
                .values(state=SNAPSHOT_ABANDONED, updated_at=_stamp(now))
            )

    def _terminate(
        self,
        operation: models.SubmissionOperation,
        target: str,
        reason: str,
        now: datetime,
    ) -> None:
        with self._db.write() as session:
            current = session.get(models.SubmissionOperation, operation.id)
            if current is None or current.state == target:
                return
            session.execute(
                update(models.SubmissionOperation)
                .where(models.SubmissionOperation.id == current.id)
                .values(
                    state=target,
                    reserved_bytes=0,
                    reserved_objects=0,
                    payload_cleanup="pending",
                    cleanup_reason=reason,
                    cleanup_due_at=_stamp(now),
                    terminal_at=_stamp(now),
                    updated_at=_stamp(now),
                )
            )
            deadline = now + _operation_ttl(current)
            session.execute(
                update(models.SubmissionReceipt)
                .where(models.SubmissionReceipt.operation_id == current.id)
                .values(expires_at=_stamp(deadline))
            )
            session.add(
                models.SubmissionCleanupTask(
                    operation_id=current.id,
                    app_id=current.app_id,
                    payload_ref=current.id,
                    state="pending",
                    reason=reason,
                    attempts=0,
                    reclaim_bytes=current.occupied_bytes,
                    reclaim_objects=current.occupied_objects,
                    next_due_at=_stamp(now),
                    created_at=_stamp(now),
                    updated_at=_stamp(now),
                    finished_at=None,
                )
            )

    def _schedule_retry(self, operation_id: str, now: datetime) -> None:
        with self._db.read() as session:
            journal = session.get(models.PublicationJournal, operation_id)
            attempts = journal.reconcile_attempts + 1 if journal else 1
        if journal is None:
            return
        backoff = self._limits.reconcile_base * min(attempts, 10)
        with self._db.write() as session:
            session.execute(
                update(models.PublicationJournal)
                .where(models.PublicationJournal.operation_id == operation_id)
                .values(
                    reconcile_attempts=attempts,
                    next_due_at=_stamp(now + backoff),
                    updated_at=_stamp(now),
                )
            )

    # ------------------------------------------------------------------
    # Git adapter helpers
    # ------------------------------------------------------------------

    def _create_commit(
        self,
        operation: models.SubmissionOperation,
        app: models.App | None,
        files: tuple[SourceFile, ...],
        summary: str,
        restored_from_version: int,
        now: datetime,
    ) -> str:
        if self._git is None or app is None:
            return ""
        parent = ""
        if app.current_version > 0:
            with self._db.read() as session:
                current = session.get(
                    models.AppRevision, (app.id, app.current_version)
                )
            if current is None or not current.git_commit:
                raise _recovery()
            parent = current.git_commit
        try:
            self._ensure_git(app.id)
            return self._git.create(
                app.id,
                parent,
                files,
                GitMetadata(
                    version=app.current_version + 1,
                    author_id=operation.actor_id,
                    created_at=now,
                    digest=_source_digest(files),
                    summary=summary,
                    submission_id=operation.id,
                    restored_from_version=restored_from_version,
                ),
            )
        except Exception as exc:
            raise _pending() from exc

    def _create_recovery_commit(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal,
        destination: Path,
    ) -> str:
        if self._git is None:
            raise _recovery()
        app = self._app(operation.app_id)
        if app is None or app.current_version != operation.base_version:
            raise _recovery()
        parent = ""
        if app.current_version > 0:
            with self._db.read() as session:
                current = session.get(
                    models.AppRevision, (app.id, app.current_version)
                )
            if current is None or not current.git_commit:
                raise _recovery()
            parent = current.git_commit
        values = _read_dir_files(destination)
        files = tuple(
            SourceFile(path=path, content=values[path])
            for path in sorted(values)
        )
        if _source_digest(files) != journal.candidate_digest:
            raise _CandidateCorrupt()
        created = _git_time(journal.created_at) or _as_git_time(self._now())
        summary = journal.summary or self._default_summary(operation.base_version)
        try:
            self._ensure_git(app.id)
            commit = self._git.create(
                app.id,
                parent,
                files,
                GitMetadata(
                    version=operation.base_version + 1,
                    author_id=operation.actor_id,
                    created_at=created,
                    digest=journal.candidate_digest,
                    summary=summary,
                    submission_id=operation.id,
                    restored_from_version=journal.restored_from_version,
                ),
            )
        except Exception as exc:
            raise _recovery() from exc
        self._set_journal_git(
            operation.id, commit, summary, journal.restored_from_version
        )
        return commit

    def _verify_journaled_git(
        self,
        operation: models.SubmissionOperation,
        journal: models.PublicationJournal,
        destination: Path,
        now: datetime,
    ) -> None:
        if self._git is None or not journal.git_commit:
            return
        app = self._app(operation.app_id)
        if app is None or app.current_version != operation.base_version:
            return
        parent = ""
        if operation.base_version > 0:
            with self._db.read() as session:
                current = session.get(
                    models.AppRevision,
                    (operation.app_id, operation.base_version),
                )
            if current is None or not current.git_commit:
                raise _JournaledGitMismatch()
            parent = current.git_commit
        try:
            commit = self._git.read(operation.app_id, journal.git_commit)
        except Exception as exc:
            raise _JournaledGitMismatch() from exc
        summary = journal.summary or self._default_summary(operation.base_version)
        created_at = _git_time(journal.created_at)
        metadata = commit.metadata
        if (
            metadata.version != operation.base_version + 1
            or metadata.author_id != operation.actor_id
            or created_at is None
            or _git_key(metadata.created_at) != created_at.rfc3339()
            or metadata.digest != journal.candidate_digest
            or metadata.summary != summary
            or metadata.restored_from_version != journal.restored_from_version
            or commit.parent != parent
        ):
            raise _JournaledGitMismatch()
        if _source_digest(commit.files) != journal.candidate_digest:
            raise _JournaledGitMismatch()
        actual = _read_dir_files(destination)
        recorded = {
            item.path: bytes(item.content) for item in commit.files
        }
        if actual != recorded:
            raise _JournaledGitMismatch()

    def _verify_revision_git(
        self,
        revision: models.AppRevision,
        files: tuple[SourceFile, ...],
    ) -> None:
        if self._git is None:
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )
        parent = ""
        if revision.version > 1:
            with self._db.read() as session:
                previous = session.get(
                    models.AppRevision,
                    (revision.app_id, revision.version - 1),
                )
            if previous is None or not previous.git_commit:
                raise _fail(
                    STAGED_SOURCE_UNAVAILABLE,
                    "Easley cannot read this app's accepted source. Contact "
                    "your workspace operator.",
                )
            parent = previous.git_commit
        try:
            commit = self._git.read(revision.app_id, revision.git_commit)
        except Exception as exc:
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            ) from exc
        created = _git_time(revision.created_at)
        metadata = commit.metadata
        if (
            commit.commit != revision.git_commit
            or commit.parent != parent
            or metadata.version != revision.version
            or metadata.author_id != revision.author_id
            or created is None
            or _git_key(metadata.created_at) != created.rfc3339()
            or metadata.digest != revision.digest
            or metadata.summary != revision.summary
            or metadata.restored_from_version != revision.restored_from_version
        ):
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )
        recorded = {
            item.path: bytes(item.content) for item in commit.files
        }
        if recorded != {item.path: item.content for item in files}:
            raise _fail(
                STAGED_SOURCE_UNAVAILABLE,
                "Easley cannot read this app's accepted source. Contact your "
                "workspace operator.",
            )

    def _confined_snapshot_path(self, relative_dir: str) -> Path:
        failure = _fail(
            STAGED_SOURCE_UNAVAILABLE,
            "Easley cannot read this app's accepted source. Contact your "
            "workspace operator.",
        )
        if (
            not relative_dir
            or relative_dir.startswith("/")
            or relative_dir.endswith("/")
            or "\\" in relative_dir
            or "\x00" in relative_dir
        ):
            raise failure
        segments = relative_dir.split("/")
        if len(segments) != 2:
            raise failure
        app_id, snapshot_ref = segments
        if not gitstore.valid_app_id(app_id) or not _valid_snapshot_ref(
            snapshot_ref
        ):
            raise failure
        candidate = self._sources_real / app_id / snapshot_ref
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise failure from exc
        if resolved != candidate or not resolved.is_relative_to(self._sources_real):
            raise failure
        return resolved

    def _ensure_git(self, app_id: str) -> None:
        if self._git is None:
            return
        ensure = getattr(self._git, "ensure", None)
        if ensure is not None:
            ensure(app_id)

    def _finalize_accepted_git(self, app_id: str, version: int) -> None:
        """Advance the accepted branch to one committed revision with CAS."""
        if self._git is None or version <= 0:
            return
        app = self._app(app_id)
        if app is None or app.deleted_at is not None:
            return
        with self._db.read() as session:
            revision = session.get(models.AppRevision, (app_id, version))
            previous = (
                session.get(models.AppRevision, (app_id, version - 1))
                if version > 1
                else None
            )
        if revision is None or not revision.git_commit:
            return
        expected = ""
        if version > 1:
            if previous is None or not previous.git_commit:
                raise _recovery()
            expected = previous.git_commit
        accept = getattr(self._git, "accept", None)
        head = getattr(self._git, "head", None)
        try:
            self._ensure_git(app_id)
            current = head(app_id) if head is not None else expected
            if current == revision.git_commit:
                return
            if current != expected:
                raise _recovery()
            if accept is not None:
                accept(app_id, expected, revision.git_commit)
            elif current != revision.git_commit:
                raise _recovery()
        except PublicationError:
            raise
        except Exception as exc:
            raise _recovery() from exc

    # ------------------------------------------------------------------
    # Small helpers
    # ------------------------------------------------------------------

    def _summary(
        self, operation: models.SubmissionOperation, request: PublishRequest
    ) -> str:
        if request.restored_from_version > 0:
            return f"Restore version {request.restored_from_version}"
        return self._default_summary(operation.base_version + 1)

    def _default_summary(self, version: int) -> str:
        return f"Update version {version}"

    def _dir_size(self, root: Path) -> int:
        total = 0
        for _, path in _walk_regular(root):
            total += os.lstat(path).st_size
        return total

    def _readable_real_dir(self, path: Path) -> bool:
        try:
            info = os.lstat(path)
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return False
        try:
            with os.scandir(path) as entries:
                next(entries, None)
        except OSError:
            return False
        return True

    def _finish_rename(self, candidate: Path, destination: Path) -> None:
        try:
            destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            os.rename(candidate, destination)
            _sync_dir(destination.parent)
            _sync_dir(self._sources / ".publish")
            _sync_dir(self._sources)
        except OSError as exc:
            raise _staging() from exc

    def _intent_landed(
        self, operation: models.SubmissionOperation, snapshot_ref: str
    ) -> tuple[bool, bool]:
        with self._db.read() as session:
            current = session.get(
                models.SubmissionOperation, operation.id
            )
            if current is None:
                return False, False
            snapshot = session.get(
                models.SnapshotOwnership, snapshot_ref
            )
            if (
                snapshot is not None
                and snapshot.snapshot_ref == snapshot_ref
                and snapshot.app_id == operation.app_id
                and snapshot.operation_id == operation.id
            ):
                return True, True
            journal = session.get(
                models.PublicationJournal, operation.id
            )
            if journal is not None and journal.snapshot_ref == snapshot_ref:
                return True, True
            if (
                current.state == STATE_OPEN
                and current.revision == operation.revision
            ):
                return False, True
            return False, False
