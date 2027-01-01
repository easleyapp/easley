"""Durable source-submission staging and replay.

Callers pass an existing app ID and expected base version. Staging keeps
uploads private to the author and checks revisions on writes. Publication
and deployment run separately.

* ``submission_operations`` and ``submission_receipts`` rows are read and
  written through the typed ORM models.
* staged objects live at ``<SUBMISSIONS_DIR>/ops/<operation>/objects/<32hex>.obj``
  and are immutable, server-named regular files.
* request identities are SHA-256 hashes of the caller's request ID, unique per
  workspace, actor and operation kind.
* a retry of an accepted mutation replays the stored receipt before any schema,
  limit, revision or expiry check.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import posixpath
import secrets
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from easley_core.audit import AuditSource
from easley_core.config import (
    MIN_SOURCE_READ_PROGRESS,
    SourceSubmission,
    default_source_submission,
)
from easley_core.json_encoding import encode_json
from easley_core.membership import is_removed
from easley_core.source.gitstore import GitTime
from easley_core.source.locks import Handle, LockError, Manager, operation_key, source_key
from easley_core.source.validate import (
    RawFile,
    SourceError,
    ValidatedSource,
    has_private_key_header,
    is_credential_path,
    validate_bytes,
)
from easley_core.store.database import Database
from easley_core.store.models import (
    App,
    AppRevision,
    SubmissionCleanupTask,
    SubmissionCursor,
    SubmissionOperation,
    SubmissionReceipt,
    SubmissionValidation,
    User,
)

from .submission_files import (
    MAX_STAGED_FILE_BYTES,
    OBJECT_OVERHEAD,
    SubmissionFileError,
    SubmissionFiles,
    valid_object_name,
)

SUBMISSION_CONTRACT_VERSION = 1

KIND_BEGIN = "begin"
KIND_INLINE = "inline"
KIND_STARTER = "starter"
_KINDS = frozenset({KIND_BEGIN, KIND_INLINE, KIND_STARTER})

MODE_FULL = "full"
MODE_INCREMENTAL = "incremental"
_MODES = frozenset({MODE_FULL, MODE_INCREMENTAL})

STATE_INITIALIZING = "initializing"
STATE_OPEN = "open"
STATE_FINALIZING = "finalizing"
STATE_PUBLISHED = "published"
STATE_CANCELLED = "cancelled"
STATE_EXPIRED = "expired"
STATE_CONFLICTED = "conflicted"
STATE_FAILED = "failed"
STATE_RECOVERY_REQUIRED = "recovery_required"

_ACTIVE_STATES = frozenset({STATE_INITIALIZING, STATE_OPEN})
_UNRESOLVED_STATES = frozenset({STATE_FINALIZING, STATE_RECOVERY_REQUIRED})
_RESOLVED_STATES = frozenset(
    {STATE_PUBLISHED, STATE_CANCELLED, STATE_EXPIRED, STATE_CONFLICTED, STATE_FAILED}
)
_STATES = (
    _ACTIVE_STATES | _UNRESOLVED_STATES | _RESOLVED_STATES
)

_METHOD_WRITE = "write"
_METHOD_PUBLISH = "publish"
_METHOD_CANCEL = "cancel"
_METHODS = frozenset({_METHOD_WRITE, _METHOD_PUBLISH, _METHOD_CANCEL})

_CLEANUP_PENDING = "pending"
_CLEANUP_PINNED = "pinned"
_CLEANUP_COMPLETE = "complete"
_CLEANUP_BLOCKED = "blocked"

_OUTCOME_ALREADY_CANCELLED = "already_cancelled"
_OUTCOME_FINALIZING = "publication_pending"
_OUTCOME_PUBLISHED = "already_published"
_OUTCOME_REVISION_CONFLICT = "submission_revision_conflict"
_OUTCOME_INVALID_STATE = "invalid_state"

NOT_CREATOR = "not_creator"
APP_NOT_FOUND = "app_not_found"
VERSION_CONFLICT = "version_conflict"
REVISION_CONFLICT = "submission_revision_conflict"
REQUEST_ID_REUSED = "request_id_reused"
REQUEST_EXPIRED = "request_expired"
OPERATION_EXPIRED = "operation_expired"
OPERATION_NOT_FOUND = "operation_not_found"
UPLOAD_INCOMPLETE = "upload_incomplete"
UPLOAD_OFFSET_CONFLICT = "upload_offset_conflict"
UPLOAD_NOT_FOUND = "upload_not_found"
FILE_INCOMPLETE = "file_incomplete"
FILE_NOT_FOUND = "file_not_found"
FILE_HASH_MISMATCH = "file_hash_mismatch"
PATCH_AMBIGUOUS = "patch_ambiguous"
PATCH_MISSING = "patch_missing"
SOURCE_CHANGED = "source_changed"
LIMIT_EXCEEDED = "limit_exceeded"
INVALID_REQUEST = "invalid_request"
STAGING_UNAVAILABLE = "staging_unavailable"
STAGED_SOURCE_UNAVAILABLE = "staged_source_unavailable"
VALIDATION_FAILED = "validation_failed"
APP_DELETING = "app_deleting"
PUBLICATION_PENDING = "publication_pending"
ALREADY_PUBLISHED = "already_published"
ALREADY_CANCELLED = "already_cancelled"
INTERNAL = "internal_error"

_MAX_METADATA_BYTES = 16 << 20
_MAX_KEY_BYTES = 256
_MAX_REFERENCE_BYTES = 128
_MAX_PATH_BYTES = 1024
_MAX_SEGMENT_BYTES = 255
_ABSOLUTE_DECODE_CEILING = 64 << 20
_ABSOLUTE_COMMAND_CEILING = 1 << 16
_ABSOLUTE_REPLACEMENT_CEILING = 1 << 16
_ABSOLUTE_FINGERPRINT_CEILING = 64 << 20
_FUTURE_SKEW = timedelta(minutes=5)
_MAX_FILES = 5000
_MAX_TOTAL_BYTES = 16 << 20
_TEMP_OBJECTS = 8
_RESULT_ENVELOPE_OVERHEAD = 512
_CURSOR_HANDLE_SAMPLE = "cur_00000000000000000000000000000000"
_MANAGED_FILES = frozenset({"Procfile", "app.json", "CHECKS", ".env"})
_MANAGED_DIRS = frozenset(
    {".git", "node_modules", "data", ".cache", "__pycache__", ".venv", "vendor"}
)
_MANAGED_SUFFIXES = (".db", ".sqlite", ".sqlite3")
_BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff2"}
)
_REQUEST_ID_BYTES = frozenset(range(0x20, 0x7F))


class SubmissionError(Exception):
    """A stable, transport-neutral source-submission outcome."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        operation_id: str = "",
        outcome: str = "",
        revision: int = 0,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable
        self.operation_id = operation_id
        self.outcome = outcome
        self.revision = revision


def _fail(code: str, message: str, *, retryable: bool = False) -> SubmissionError:
    return SubmissionError(code, message, retryable=retryable)


def _internal() -> SubmissionError:
    return _fail(
        INTERNAL,
        "Easley could not complete this request. Try again, or contact your "
        "workspace operator if it continues.",
        retryable=True,
    )


def _corrupt_staged() -> SubmissionError:
    return _fail(
        STAGED_SOURCE_UNAVAILABLE,
        "Easley detected corrupted staged source and cannot use it. Cancel this "
        "upload and submit those bytes again.",
    )


def _staging_unavailable() -> SubmissionError:
    return _fail(
        STAGING_UNAVAILABLE,
        "Easley is temporarily unable to stage that change. Try again shortly.",
        retryable=True,
    )


def _validate_request_id(value: str) -> None:
    encoded = value.encode("utf-8")
    if not 1 <= len(encoded) <= 128 or any(
        byte not in _REQUEST_ID_BYTES for byte in encoded
    ):
        raise _fail(
            INVALID_REQUEST, "request_id must be 1 to 128 printable characters."
        )


def _hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _valid_sha256(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _format_time(value: datetime) -> str:
    return GitTime.from_datetime(_utc(value)).rfc3339()


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return GitTime.parse(value).to_datetime()
    except (ValueError, OverflowError) as exc:
        raise _internal() from exc


def _nanoseconds(value: timedelta) -> int:
    return int(value.total_seconds() * 1_000_000_000)


def _timedelta_nanoseconds(nanoseconds: int) -> timedelta:
    return timedelta(microseconds=nanoseconds // 1_000)


def _parse_instant(value: datetime | str) -> GitTime:
    try:
        if isinstance(value, datetime):
            return GitTime.from_datetime(_utc(value))
        return GitTime.parse(value)
    except (ValueError, OverflowError, TypeError) as exc:
        raise _fail(
            INVALID_REQUEST,
            "request_created_at must be an RFC 3339 timestamp.",
        ) from exc


def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if isinstance(value, Mapping):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, datetime):
        return _format_time(value)
    return value


def _compact_json(value: Any) -> str:
    """Encode staged bytes and timestamps in submission records."""
    return encode_json(_jsonable(value))


@dataclass(frozen=True, slots=True)
class SubmissionActor:
    """Caller authority bound to one workspace and user."""

    workspace_id: int
    user_id: int
    can_manage: bool = True
    operator: bool = False
    audit_source: AuditSource = field(default="unknown", compare=False)


@dataclass(frozen=True, slots=True)
class StageFile:
    """One decoded source file supplied for initialization or publication."""

    path: str
    content: bytes
    binary: bool | None = None


@dataclass(frozen=True, slots=True)
class Replacement:
    old: str
    new: str


@dataclass(frozen=True, slots=True)
class Change:
    """One declared mutation in a write batch."""

    type: str
    path: str = ""
    content: str = ""
    encoding: str = ""
    expected_size: int | None = None
    expected_sha256: str = ""
    upload_id: str = ""
    offset: int | None = None
    complete: bool = False
    replacements: tuple[Replacement, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        if self.path:
            out["path"] = self.path
        if self.content:
            out["content"] = self.content
        if self.encoding:
            out["encoding"] = self.encoding
        if self.expected_size is not None:
            out["expected_size"] = self.expected_size
        if self.expected_sha256:
            out["expected_sha256"] = self.expected_sha256
        if self.upload_id:
            out["upload_id"] = self.upload_id
        if self.offset is not None:
            out["offset"] = self.offset
        if self.complete:
            out["complete"] = True
        if self.replacements:
            out["replacements"] = [
                {"old": item.old, "new": item.new} for item in self.replacements
            ]
        return out


@dataclass(frozen=True, slots=True)
class BeginRequest:
    """Bind one full or incremental submission to an existing app."""

    app_id: str
    base_version: int
    request_id: str
    request_created_at: datetime | str
    mode: str = MODE_FULL
    kind: str = KIND_BEGIN
    inline_digest: str = ""
    base_files: Sequence[StageFile | Mapping[str, Any] | tuple[str, bytes]] | None = None
    base_digest: str = ""


@dataclass(frozen=True, slots=True)
class WriteRequest:
    """One bounded batch of changes at an expected submission revision."""

    operation_id: str
    expected_revision: int
    request_id: str
    changes: Sequence[Change | Mapping[str, Any]]


@dataclass(frozen=True, slots=True)
class CancelRequest:
    """Cancel one mutable submission with a stable retry identity."""

    operation_id: str
    expected_revision: int
    request_id: str


@dataclass(slots=True)
class SubmissionLimits:
    """Effective source-submission bounds exposed to adapters."""

    transfer_bytes: int
    read_bytes: int
    metadata_items: int
    tool_input_bytes: int
    tool_result_bytes: int
    staging_bytes: int
    staging_inodes: int
    max_mutations: int
    max_active_operations: int

    def as_dict(self) -> dict[str, int]:
        return {
            "transfer_bytes": self.transfer_bytes,
            "read_bytes": self.read_bytes,
            "metadata_items": self.metadata_items,
            "tool_input_bytes": self.tool_input_bytes,
            "tool_result_bytes": self.tool_result_bytes,
            "staging_bytes": self.staging_bytes,
            "staging_inodes": self.staging_inodes,
            "max_mutations": self.max_mutations,
            "max_active_operations": self.max_active_operations,
        }


@dataclass(slots=True)
class ChangeResult:
    type: str
    path: str = ""
    upload_id: str = ""
    next_offset: int = 0
    complete: bool = False
    size: int = 0
    sha256: str = ""
    checked_original: bool = False

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        if self.path:
            out["path"] = self.path
        if self.upload_id:
            out["upload_id"] = self.upload_id
        if self.next_offset:
            out["next_offset"] = self.next_offset
        if self.complete:
            out["complete"] = True
        if self.size:
            out["size"] = self.size
        if self.sha256:
            out["sha256"] = self.sha256
        if self.checked_original:
            out["checked_original"] = True
        return out


@dataclass(slots=True)
class BeginResult:
    operation_id: str
    app_id: str
    base_version: int
    mode: str
    revision: int
    state: str
    expires_at: datetime
    server_time: datetime
    replayed: bool
    limits: SubmissionLimits

    def as_dict(self) -> dict[str, Any]:
        return {
            "contract_version": SUBMISSION_CONTRACT_VERSION,
            "submission_id": self.operation_id,
            "app_id": self.app_id,
            "base_version": self.base_version,
            "mode": self.mode,
            "submission_revision": self.revision,
            "state": self.state,
            "expires_at": _format_time(self.expires_at),
            "server_time": _format_time(self.server_time),
            "replayed": self.replayed,
            "limits": self.limits.as_dict(),
        }


@dataclass(slots=True)
class ReceiptSelector:
    method: str
    request_id: str

    def as_dict(self) -> dict[str, str]:
        return {"method": self.method, "request_id": self.request_id}


@dataclass(slots=True)
class WriteResult:
    operation_id: str
    revision: int
    state: str
    results: list[ChangeResult]
    items_total: int
    results_complete: bool
    replayed: bool
    next_cursor: str = ""
    receipt_selector: ReceiptSelector | None = None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "contract_version": SUBMISSION_CONTRACT_VERSION,
            "submission_id": self.operation_id,
            "submission_revision": self.revision,
            "state": self.state,
            "results": [result.as_dict() for result in self.results],
            "items_total": self.items_total,
            "results_complete": self.results_complete,
            "replayed": self.replayed,
        }
        if self.next_cursor:
            out["next_cursor"] = self.next_cursor
        if self.receipt_selector is not None:
            out["receipt_selector"] = self.receipt_selector.as_dict()
        return out


@dataclass(slots=True)
class CancelResult:
    operation_id: str
    state: str
    revision: int
    replayed: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "contract_version": SUBMISSION_CONTRACT_VERSION,
            "submission_id": self.operation_id,
            "state": self.state,
            "submission_revision": self.revision,
            "replayed": self.replayed,
        }


@dataclass(slots=True)
class ContentChunk:
    content: str
    encoding: str
    offset: int
    next_offset: int
    eof: bool
    stored_size: int
    stored_sha256: str
    effective_limit: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "content": self.content,
            "encoding": self.encoding,
            "offset": self.offset,
            "next_offset": self.next_offset,
            "eof": self.eof,
            "stored_size": self.stored_size,
            "stored_sha256": self.stored_sha256,
            "effective_limit": self.effective_limit,
        }


@dataclass(slots=True)
class ReadStagedResult:
    operation_id: str
    revision: int
    file: ContentChunk
    pending: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "contract_version": SUBMISSION_CONTRACT_VERSION,
            "submission_id": self.operation_id,
            "submission_revision": self.revision,
            "source_scope": "staged",
            "file": self.file.as_dict(),
            "pending": self.pending,
        }


@dataclass(frozen=True, slots=True)
class UploadPrefix:
    """Acknowledged prefix evidence for one active upload.

    ``sha256`` covers exactly the ``offset`` bytes the operation lock observed.
    """

    upload_id: str
    path: str
    offset: int
    sha256: str
    expected_size: int | None = None


@dataclass(slots=True)
class ReceiptView:
    method: str
    request_id: str
    fingerprint: str
    success: bool
    error_code: str
    revision: int
    results: list[ChangeResult]
    state: str
    created_at: datetime
    expires_at: datetime

    def as_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "request_id": self.request_id,
            "fingerprint": self.fingerprint,
            "success": self.success,
            "error_code": self.error_code,
            "submission_revision": self.revision,
            "results": [result.as_dict() for result in self.results],
            "state": self.state,
            "created_at": _format_time(self.created_at),
            "expires_at": _format_time(self.expires_at),
        }


@dataclass(slots=True)
class CleanupReport:
    completed: int = 0
    blocked: int = 0
    skipped: int = 0


@dataclass(slots=True)
class _StagedFile:
    path: str
    size: int
    sha256: str
    object: str
    binary: bool = False
    checked_original: bool = False
    expected_kind: str = ""

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "path": self.path,
            "size": self.size,
            "sha256": self.sha256,
            "object": self.object,
        }
        if self.binary:
            out["binary"] = True
        if self.checked_original:
            out["checked_original"] = True
        if self.expected_kind:
            out["expected_kind"] = self.expected_kind
        return out

    @classmethod
    def from_mapping(cls, value: Any) -> "_StagedFile":
        if not isinstance(value, Mapping):
            raise _internal()
        path = value.get("path")
        size = value.get("size")
        digest = value.get("sha256")
        obj = value.get("object")
        if (
            not isinstance(path, str)
            or not isinstance(size, int)
            or not isinstance(digest, str)
            or not isinstance(obj, str)
            or not valid_object_name(obj)
            or size < 0
        ):
            raise _internal()
        return cls(
            path=path,
            size=size,
            sha256=digest,
            object=obj,
            binary=bool(value.get("binary", False)),
            checked_original=bool(value.get("checked_original", False)),
            expected_kind=str(value.get("expected_kind", "")),
        )


@dataclass(slots=True)
class _Declaration:
    expected_size: int | None = None
    expected_sha256: str = ""
    binary: bool = False

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.expected_size is not None:
            out["expected_size"] = self.expected_size
        if self.expected_sha256:
            out["expected_sha256"] = self.expected_sha256
        if self.binary:
            out["binary"] = True
        return out

    @classmethod
    def from_mapping(cls, value: Any) -> "_Declaration":
        if not isinstance(value, Mapping):
            raise _internal()
        size = value.get("expected_size")
        if size is not None and (not isinstance(size, int) or size < 0):
            raise _internal()
        digest = value.get("expected_sha256", "")
        if not isinstance(digest, str) or (digest and not _valid_sha256(digest)):
            raise _internal()
        return cls(
            expected_size=size,
            expected_sha256=digest,
            binary=bool(value.get("binary", False)),
        )


@dataclass(slots=True)
class _TreeMeta:
    mode: str
    mutations: int = 0
    inline_digest: str = ""
    files: dict[str, _StagedFile] = field(default_factory=dict)
    declarations: dict[str, _Declaration] = field(default_factory=dict)

    @classmethod
    def new(cls, mode: str) -> "_TreeMeta":
        return cls(mode=mode)

    @classmethod
    def parse(cls, raw: str) -> "_TreeMeta":
        if not raw:
            return cls.new("")
        try:
            value = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise _internal() from exc
        if not isinstance(value, Mapping):
            raise _internal()
        mode = value.get("mode", "")
        if not isinstance(mode, str):
            raise _internal()
        tree = cls.new(mode)
        mutations = value.get("mutations", 0)
        if not isinstance(mutations, int) or mutations < 0:
            raise _internal()
        tree.mutations = mutations
        inline = value.get("inline_digest", "")
        if not isinstance(inline, str):
            raise _internal()
        tree.inline_digest = inline
        files = value.get("files", {})
        if not isinstance(files, Mapping):
            raise _internal()
        tree.files = {
            str(path): _StagedFile.from_mapping(entry)
            for path, entry in files.items()
        }
        declarations = value.get("declarations", {})
        if not isinstance(declarations, Mapping):
            raise _internal()
        tree.declarations = {
            str(path): _Declaration.from_mapping(entry)
            for path, entry in declarations.items()
        }
        return tree

    def to_json(self) -> str:
        value: dict[str, Any] = {"mode": self.mode}
        if self.mutations:
            value["mutations"] = self.mutations
        if self.inline_digest:
            value["inline_digest"] = self.inline_digest
        value["files"] = {
            path: self.files[path].as_dict() for path in sorted(self.files)
        }
        if self.declarations:
            value["declarations"] = {
                path: self.declarations[path].as_dict()
                for path in sorted(self.declarations)
            }
        return _compact_json(value)

    def referenced_objects(self) -> set[str]:
        return {entry.object for entry in self.files.values() if entry.object}


@dataclass(slots=True)
class _UploadChunk:
    object: str
    size: int
    sha256: str

    def as_dict(self) -> dict[str, Any]:
        return {"object": self.object, "size": self.size, "sha256": self.sha256}

    @classmethod
    def from_mapping(cls, value: Any) -> "_UploadChunk":
        if not isinstance(value, Mapping) or set(value) - {"object", "size", "sha256"}:
            raise _internal()
        obj = value.get("object")
        size = value.get("size")
        digest = value.get("sha256")
        if (
            not isinstance(obj, str)
            or not valid_object_name(obj)
            or not isinstance(size, int)
            or size < 0
            or size > MAX_STAGED_FILE_BYTES
            or not isinstance(digest, str)
            or not _valid_sha256(digest)
        ):
            raise _internal()
        return cls(obj, size, digest)


@dataclass(slots=True)
class _StagedUpload:
    upload_id: str
    path: str
    offset: int = 0
    objects: list[_UploadChunk] = field(default_factory=list)
    expected_size: int | None = None
    expected_sha256: str = ""
    binary: bool = False
    owns_declaration: bool = False

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "upload_id": self.upload_id,
            "path": self.path,
            "offset": self.offset,
        }
        if self.objects:
            out["objects"] = [item.as_dict() for item in self.objects]
        if self.expected_size is not None:
            out["expected_size"] = self.expected_size
        if self.expected_sha256:
            out["expected_sha256"] = self.expected_sha256
        if self.binary:
            out["binary"] = True
        if self.owns_declaration:
            out["owns_declaration"] = True
        return out

    @classmethod
    def from_mapping(cls, value: Any) -> "_StagedUpload":
        if not isinstance(value, Mapping):
            raise _internal()
        upload_id = value.get("upload_id")
        path = value.get("path")
        offset = value.get("offset")
        if (
            not isinstance(upload_id, str)
            or not isinstance(path, str)
            or not isinstance(offset, int)
            or offset < 0
            or offset > MAX_STAGED_FILE_BYTES
        ):
            raise _internal()
        objects = value.get("objects", [])
        if not isinstance(objects, list):
            raise _internal()
        expected_size = value.get("expected_size")
        if expected_size is not None and (
            not isinstance(expected_size, int) or expected_size < 0
        ):
            raise _internal()
        expected_sha = value.get("expected_sha256", "")
        if not isinstance(expected_sha, str) or (
            expected_sha and not _valid_sha256(expected_sha)
        ):
            raise _internal()
        return cls(
            upload_id=upload_id,
            path=path,
            offset=offset,
            objects=[_UploadChunk.from_mapping(item) for item in objects],
            expected_size=expected_size,
            expected_sha256=expected_sha,
            binary=bool(value.get("binary", False)),
            owns_declaration=bool(value.get("owns_declaration", False)),
        )


@dataclass(slots=True)
class _UploadMeta:
    uploads: dict[str, _StagedUpload] = field(default_factory=dict)
    paths: dict[str, str] = field(default_factory=dict)

    @classmethod
    def parse(cls, raw: str) -> "_UploadMeta":
        if not raw:
            return cls()
        try:
            value = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise _internal() from exc
        if not isinstance(value, Mapping):
            raise _internal()
        uploads = value.get("uploads", {})
        paths = value.get("paths", {})
        if not isinstance(uploads, Mapping) or not isinstance(paths, Mapping):
            raise _internal()
        return cls(
            uploads={
                str(key): _StagedUpload.from_mapping(item)
                for key, item in uploads.items()
            },
            paths={str(key): str(item) for key, item in paths.items()},
        )

    def to_json(self) -> str:
        value: dict[str, Any] = {
            "uploads": {
                key: self.uploads[key].as_dict() for key in sorted(self.uploads)
            }
        }
        if self.paths:
            value["paths"] = {
                key: self.paths[key] for key in sorted(self.paths)
            }
        return _compact_json(value)

    def referenced_objects(self) -> set[str]:
        return {
            chunk.object
            for upload in self.uploads.values()
            for chunk in upload.objects
            if chunk.object
        }


@dataclass(slots=True)
class _ParsedChange:
    change: Change
    decoded: bytes = b""


@dataclass(slots=True)
class _Accounted:
    bytes: int
    objects: int


@dataclass(slots=True)
class _MutationResult:
    receipt: SubmissionReceipt
    operation: SubmissionOperation
    replayed: bool


class _SubmissionLocks:
    """Cross-process advisory stripe locks for staged source operations."""

    def __init__(self, root: Path, *, timeout: float = 30.0) -> None:
        self._manager = Manager(root)
        self._timeout = timeout if timeout > 0 else None

    def try_acquire(self, key: str) -> Handle | None:
        try:
            return self._manager.try_acquire(key)
        except LockError as exc:
            raise _staging_unavailable() from exc

    def acquire(self, key: str) -> Handle:
        try:
            return self._manager.acquire(key, timeout=self._timeout)
        except LockError as exc:
            raise _staging_unavailable() from exc

    @staticmethod
    def release(handle: Handle | None) -> None:
        if handle is not None:
            handle.release()

    def operation_locks(self, app_id: str, operation_id: str) -> "_LockScope":
        return _LockScope(
            self,
            (source_key(app_id), operation_key(operation_id)),
            blocking=True,
        )

    def try_operation_locks(
        self, app_id: str, operation_id: str
    ) -> "_LockScope | None":
        scope = _LockScope(
            self,
            (source_key(app_id), operation_key(operation_id)),
            blocking=False,
        )
        if scope.acquire():
            return scope
        return None


class _LockScope:
    def __init__(
        self, manager: _SubmissionLocks, keys: Iterable[str], *, blocking: bool
    ) -> None:
        self.manager = manager
        self.keys = tuple(keys)
        self.blocking = blocking
        self.held: list[Handle] = []

    def acquire(self) -> bool:
        try:
            for key in self.keys:
                handle = (
                    self.manager.acquire(key)
                    if self.blocking
                    else self.manager.try_acquire(key)
                )
                if handle is None:
                    self.release()
                    return False
                self.held.append(handle)
        except BaseException:
            self.release()
            raise
        return True

    def release(self) -> None:
        for descriptor in reversed(self.held):
            self.manager.release(descriptor)
        self.held.clear()

    def __enter__(self) -> "_LockScope":
        if not self.held and not self.acquire():
            raise _staging_unavailable()
        return self

    def __exit__(self, *_: object) -> None:
        self.release()


def _stage_files(
    values: Sequence[StageFile | Mapping[str, Any] | tuple[str, bytes]] | None,
) -> list[StageFile]:
    if values is None:
        return []
    out: list[StageFile] = []
    for value in values:
        if isinstance(value, StageFile):
            out.append(value)
        elif isinstance(value, Mapping):
            path = value.get("path")
            content = value.get("content")
            if isinstance(content, str):
                content = content.encode("utf-8")
            if not isinstance(path, str) or not isinstance(content, bytes):
                raise _fail(INVALID_REQUEST, "Invalid base source file.")
            out.append(
                StageFile(path, content, value.get("binary"))
            )
        elif (
            isinstance(value, tuple)
            and len(value) == 2
            and isinstance(value[0], str)
            and isinstance(value[1], (bytes, bytearray))
        ):
            out.append(StageFile(value[0], bytes(value[1])))
        else:
            raise _fail(INVALID_REQUEST, "Invalid base source file.")
    return out


def _source_digest(files: Sequence[StageFile]) -> str:
    digest = hashlib.sha256()
    for item in sorted(files, key=lambda entry: entry.path):
        path = item.path.encode("utf-8")
        digest.update(len(path).to_bytes(8, "big"))
        digest.update(path)
        digest.update(len(item.content).to_bytes(8, "big"))
        digest.update(item.content)
    return digest.hexdigest()


def staged_tree_digest(files: Mapping[str, _StagedFile]) -> str:
    """Hash the editable inventory with sorted paths, lengths and a v1 prefix."""
    digest = hashlib.sha256()
    digest.update(b"easley-editable-source-v1")
    digest.update(b"\x00")
    for path in sorted(files):
        entry = files[path]
        encoded = path.encode("utf-8")
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
        digest.update(entry.size.to_bytes(8, "big"))
        try:
            digest.update(bytes.fromhex(entry.sha256))
        except ValueError:
            continue
    return digest.hexdigest()


def _is_binary_path(path: str) -> bool:
    return posixpath.splitext(path)[1].lower() in _BINARY_SUFFIXES


def _validate_staged_path(path: str) -> None:
    if not path:
        raise _fail(INVALID_REQUEST, "A change is missing its file path.")
    encoded = path.encode("utf-8")
    if len(encoded) > _MAX_PATH_BYTES:
        raise _fail(LIMIT_EXCEEDED, "That file path is too long.")
    if path.startswith("/") or path.endswith("/"):
        raise _fail(INVALID_REQUEST, "Invalid file path in a change.")
    if posixpath.normpath(path) != path:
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


def _validate_change_path(path: str) -> None:
    _validate_staged_path(path)
    if _managed_source_path(path):
        raise _fail(
            INVALID_REQUEST,
            "Deployment configuration is managed by Easley and cannot be submitted.",
        )


def _validate_writable_path(path: str) -> None:
    _validate_change_path(path)
    if is_credential_path(path):
        raise _credential_file(path)


def _credential_file(path: str) -> SubmissionError:
    return _fail(
        INVALID_REQUEST,
        f"Credential files cannot be submitted: {path}. Remove it or "
        "store secrets in app configuration instead.",
    )


def _decode_content(content: str, encoding: str) -> bytes:
    if encoding == "utf8":
        try:
            return content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise _fail(
                INVALID_REQUEST,
                "Content is not valid UTF-8; use base64 encoding.",
            ) from exc
    if encoding == "base64":
        try:
            return base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise _fail(INVALID_REQUEST, "Content is not valid base64.") from exc
    raise _fail(INVALID_REQUEST, "Encoding must be utf8 or base64.")


def _validate_expected(size: int | None, sha256: str) -> None:
    if size is not None and size < 0:
        raise _fail(INVALID_REQUEST, "expected_size must be nonnegative.")
    if sha256 and not _valid_sha256(sha256):
        raise _fail(
            INVALID_REQUEST, "expected_sha256 must be 64 lowercase hex characters."
        )


def _validate_change_shape(change: Change) -> None:
    kind = change.type
    if kind == "declare_file":
        if (
            change.content
            or change.encoding
            or change.upload_id
            or change.offset is not None
            or change.complete
            or change.replacements
        ):
            raise _fail(INVALID_REQUEST, "declare_file has unexpected fields.")
        if not change.path:
            raise _fail(INVALID_REQUEST, "declare_file requires a path.")
        _validate_expected(change.expected_size, change.expected_sha256)
    elif kind == "put_file":
        if (
            change.upload_id
            or change.offset is not None
            or change.complete
            or change.replacements
        ):
            raise _fail(INVALID_REQUEST, "put_file has unexpected fields.")
        if not change.path:
            raise _fail(INVALID_REQUEST, "put_file requires a path.")
        if change.encoding not in ("utf8", "base64"):
            raise _fail(INVALID_REQUEST, "put_file encoding must be utf8 or base64.")
        _validate_expected(change.expected_size, change.expected_sha256)
    elif kind == "open_file":
        if (
            change.content
            or change.encoding
            or change.upload_id
            or change.offset is not None
            or change.complete
            or change.replacements
        ):
            raise _fail(INVALID_REQUEST, "open_file has unexpected fields.")
        if not change.path:
            raise _fail(INVALID_REQUEST, "open_file requires a path.")
        _validate_expected(change.expected_size, change.expected_sha256)
    elif kind == "write_chunk":
        if not change.upload_id:
            raise _fail(INVALID_REQUEST, "write_chunk requires an upload_id.")
        if (
            change.path
            or change.replacements
            or change.expected_sha256
            or change.expected_size is not None
        ):
            raise _fail(INVALID_REQUEST, "write_chunk has unexpected fields.")
        if change.encoding not in ("utf8", "base64"):
            raise _fail(INVALID_REQUEST, "write_chunk encoding must be utf8 or base64.")
        if change.offset is None or change.offset < 0:
            raise _fail(
                INVALID_REQUEST, "write_chunk requires a nonnegative offset."
            )
    elif kind == "cancel_file":
        if not change.upload_id:
            raise _fail(INVALID_REQUEST, "cancel_file requires an upload_id.")
        if (
            change.path
            or change.content
            or change.encoding
            or change.offset is not None
            or change.complete
            or change.replacements
            or change.expected_size is not None
            or change.expected_sha256
        ):
            raise _fail(INVALID_REQUEST, "cancel_file has unexpected fields.")
    elif kind == "delete_file":
        if not change.path:
            raise _fail(INVALID_REQUEST, "delete_file requires a path.")
        if (
            change.content
            or change.encoding
            or change.upload_id
            or change.offset is not None
            or change.complete
            or change.replacements
            or change.expected_size is not None
        ):
            raise _fail(INVALID_REQUEST, "delete_file has unexpected fields.")
        if change.expected_sha256 and not _valid_sha256(change.expected_sha256):
            raise _fail(
                INVALID_REQUEST,
                "expected_sha256 must be 64 lowercase hex characters.",
            )
    elif kind == "patch_file":
        if not change.path:
            raise _fail(INVALID_REQUEST, "patch_file requires a path.")
        if (
            change.content
            or change.encoding
            or change.upload_id
            or change.offset is not None
            or change.complete
            or change.expected_size is not None
        ):
            raise _fail(INVALID_REQUEST, "patch_file has unexpected fields.")
        if not change.expected_sha256 or not _valid_sha256(change.expected_sha256):
            raise _fail(
                INVALID_REQUEST,
                "patch_file requires expected_sha256 of the current stored file.",
            )
        if not change.replacements:
            raise _fail(
                INVALID_REQUEST, "patch_file requires at least one replacement."
            )
        for replacement in change.replacements:
            if not replacement.old:
                raise _fail(
                    INVALID_REQUEST,
                    "patch replacements require a nonempty old value.",
                )
    else:
        raise _fail(
            INVALID_REQUEST,
            "Unknown change type. Use declare_file, put_file, open_file, "
            "write_chunk, cancel_file, delete_file or patch_file.",
        )


def _coerce_change(value: Change | Mapping[str, Any]) -> Change:
    if isinstance(value, Change):
        return value
    if not isinstance(value, Mapping):
        raise _fail(INVALID_REQUEST, "Invalid change.")
    replacements = tuple(
        Replacement(str(item.get("old", "")), str(item.get("new", "")))
        for item in value.get("replacements", ())
        if isinstance(item, Mapping)
    )
    return Change(
        type=str(value.get("type", "")),
        path=str(value.get("path", "")),
        content=str(value.get("content", "")),
        encoding=str(value.get("encoding", "")),
        expected_size=value.get("expected_size"),
        expected_sha256=str(value.get("expected_sha256", "")),
        upload_id=str(value.get("upload_id", "")),
        offset=value.get("offset"),
        complete=bool(value.get("complete", False)),
        replacements=replacements,
    )


def _overlapping_count(value: str, needle: str) -> int:
    if not needle:
        return 0
    count = 0
    start = 0
    while True:
        index = value.find(needle, start)
        if index == -1:
            return count
        count += 1
        start = index + 1


def _reserve_for(mode: str, limits: SourceSubmission) -> tuple[int, int]:
    final_bytes = _MAX_TOTAL_BYTES
    base = final_bytes if mode == MODE_INCREMENTAL else 0
    objects = _MAX_FILES + limits.max_mutations + _TEMP_OBJECTS
    total = base + 2 * final_bytes + objects * OBJECT_OVERHEAD
    return total, objects


def _max_reserve_bounds(limits: SourceSubmission) -> tuple[int, int]:
    max_bytes = 0
    max_objects = 0
    for mode in (MODE_FULL, MODE_INCREMENTAL):
        total, objects = _reserve_for(mode, limits)
        max_bytes = max(max_bytes, total)
        max_objects = max(max_objects, objects)
    return max_bytes, max_objects


def _operation_receipt_ttl(operation: SubmissionOperation) -> timedelta:
    if operation.receipt_ttl_nanos > 0:
        return _timedelta_nanoseconds(operation.receipt_ttl_nanos)
    return default_source_submission().operation_ttl


def _receipt_deadline(operation: SubmissionOperation) -> datetime | None:
    terminal = _parse_time(operation.terminal_at)
    if operation.state not in _RESOLVED_STATES or terminal is None:
        return None
    return terminal + _operation_receipt_ttl(operation)


def _receipts_expired(operation: SubmissionOperation, now: datetime) -> bool:
    deadline = _receipt_deadline(operation)
    return deadline is not None and now >= deadline


def _submission_expired(operation: SubmissionOperation, now: datetime) -> bool:
    idle = _parse_time(operation.idle_expires_at)
    absolute = _parse_time(operation.absolute_expires_at)
    return (idle is not None and now >= idle) or (
        absolute is not None and now >= absolute
    )


def _valid_transition(source: str, target: str) -> bool:
    transitions = {
        STATE_INITIALIZING: {
            STATE_OPEN,
            STATE_CANCELLED,
            STATE_EXPIRED,
            STATE_CONFLICTED,
            STATE_FAILED,
        },
        STATE_OPEN: {
            STATE_FINALIZING,
            STATE_CANCELLED,
            STATE_EXPIRED,
            STATE_CONFLICTED,
            STATE_FAILED,
        },
        STATE_FINALIZING: {
            STATE_PUBLISHED,
            STATE_FAILED,
            STATE_RECOVERY_REQUIRED,
        },
        STATE_RECOVERY_REQUIRED: {STATE_PUBLISHED, STATE_FAILED},
    }
    return target in transitions.get(source, set())


def _write_fingerprint(operation_id: str, revision: int, changes: Sequence[Change]) -> str:
    if not operation_id or len(operation_id) > _MAX_REFERENCE_BYTES:
        raise _fail(INVALID_REQUEST, "Invalid submission reference.")
    if len(changes) > _ABSOLUTE_COMMAND_CEILING:
        raise _fail(LIMIT_EXCEEDED, "Too many changes in one call.")
    replacements = sum(len(change.replacements) for change in changes)
    if replacements > _ABSOLUTE_REPLACEMENT_CEILING:
        raise _fail(LIMIT_EXCEEDED, "Too many replacements in one call.")

    total_fields = 0
    for change in changes:
        total_fields += 16 + sum(
            len(value)
            for value in (
                change.type,
                change.path,
                change.content,
                change.encoding,
                change.upload_id,
                change.expected_sha256,
            )
        )
        for replacement in change.replacements:
            total_fields += 8 + len(replacement.old) + len(replacement.new)
        if total_fields > _ABSOLUTE_FINGERPRINT_CEILING:
            raise _fail(
                LIMIT_EXCEEDED,
                "This call's input is larger than the maximum canonical size.",
            )

    entries: list[Any] = []
    total_decoded = 0
    for change in changes:
        reps = [[item.old, item.new] for item in change.replacements]
        shape_ok = True
        try:
            _validate_change_shape(change)
        except SubmissionError:
            shape_ok = False
        decoded: bytes | None = None
        if shape_ok and change.type in ("put_file", "write_chunk"):
            if len(change.content) > _ABSOLUTE_DECODE_CEILING or (
                total_decoded + len(change.content) > _ABSOLUTE_DECODE_CEILING
            ):
                raise _fail(
                    LIMIT_EXCEEDED, "This call exceeds the maximum decodable size."
                )
            try:
                decoded = _decode_content(change.content, change.encoding)
            except SubmissionError:
                decoded = None
        if decoded is not None:
            entries.append(
                [
                    change.type,
                    change.path,
                    change.upload_id,
                    change.offset,
                    change.complete,
                    change.expected_size,
                    change.expected_sha256,
                    "decoded",
                    decoded,
                    reps,
                ]
            )
            total_decoded += len(decoded)
        else:
            entries.append(
                [
                    change.type,
                    change.path,
                    change.content,
                    change.encoding,
                    change.upload_id,
                    change.offset,
                    change.complete,
                    change.expected_size,
                    change.expected_sha256,
                    "raw",
                    reps,
                ]
            )
    return _sha256_hex(
        _compact_json(["write", operation_id, revision, len(changes), entries]).encode(
            "utf-8"
        )
    )


class SubmissionService:
    """Persist staged source submissions without publishing or deploying them."""

    def __init__(
        self,
        database: Database,
        submissions_dir: Path | str,
        *,
        limits: SourceSubmission | None = None,
        now: Callable[[], datetime] | None = None,
        available_bytes: Callable[[], int] | None = None,
        lock_timeout: float = 30.0,
    ) -> None:
        self._db = database
        self._limits = (limits or default_source_submission()).with_defaults()
        self._limits.validate()
        max_bytes, max_objects = _max_reserve_bounds(self._limits)
        if self._limits.staging_bytes < max_bytes:
            raise ValueError(
                "SOURCE_STAGING_BYTES cannot admit one submission: needs at "
                f"least {max_bytes}"
            )
        if self._limits.staging_inodes < max_objects:
            raise ValueError(
                "SOURCE_STAGING_INODES cannot admit one submission: needs at "
                f"least {max_objects}"
            )
        self._files = SubmissionFiles(Path(submissions_dir))
        self._files.ensure_root()
        self._now = now or _now_utc
        self._available_bytes = available_bytes
        self._locks = _SubmissionLocks(
            Path(submissions_dir) / "locks", timeout=lock_timeout
        )

    # ------------------------------------------------------------------
    # Read-only views and authority
    # ------------------------------------------------------------------

    @property
    def files(self) -> SubmissionFiles:
        return self._files

    @property
    def limits(self) -> SubmissionLimits:
        configured = self._limits
        return SubmissionLimits(
            transfer_bytes=configured.transfer_bytes,
            read_bytes=configured.read_bytes,
            metadata_items=configured.metadata_items,
            tool_input_bytes=configured.tool_input_bytes,
            tool_result_bytes=configured.tool_result_bytes,
            staging_bytes=configured.staging_bytes,
            staging_inodes=configured.staging_inodes,
            max_mutations=configured.max_mutations,
            max_active_operations=configured.max_active_operations,
        )

    def assemble_for_publication(self, operation: SubmissionOperation) -> ValidatedSource:
        """Read and validate the staged bytes under the caller's publication locks."""
        tree = _TreeMeta.parse(operation.tree_metadata)
        uploads = _UploadMeta.parse(operation.upload_metadata)
        if uploads.uploads or tree.declarations.keys() - tree.files.keys():
            raise _fail(
                FILE_INCOMPLETE,
                "This submission is missing files. Finish the transfer before publishing.",
            )
        if any(_managed_source_path(path) for path in tree.files):
            raise _fail(
                INVALID_REQUEST,
                "Deployment configuration is managed by Easley and cannot be submitted.",
            )
        try:
            return validate_bytes(self._validation_files(operation.id, tree))
        except SourceError as exc:
            raise _fail(
                VALIDATION_FAILED,
                "The source did not pass Easley validation. Inspect this submission for details.",
            ) from exc

    def _validation_files(self, operation_id: str, tree: _TreeMeta) -> list[RawFile]:
        if len(tree.files) > _MAX_FILES:
            raise _corrupt_staged()
        files: list[RawFile] = []
        total = 0
        for path, staged in sorted(tree.files.items()):
            total += staged.size
            if path != staged.path or not 0 <= staged.size <= MAX_STAGED_FILE_BYTES:
                raise _corrupt_staged()
            if total > _MAX_TOTAL_BYTES:
                raise _corrupt_staged()
            files.append(RawFile(path, self._read_file(operation_id, staged)))
        return files

    def validate(self, actor: SubmissionActor, operation_id: str, expected_revision: int) -> dict:
        """Validate the current stage revision and save diagnostics without publishing."""
        self._require_actor(actor)
        if expected_revision < 0:
            raise _fail(INVALID_REQUEST, "A nonnegative submission_revision is required.")
        operation = self._check_authority(operation_id, actor, payload=False)
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._check_authority(operation_id, actor, payload=True)
            if operation.state == STATE_INITIALIZING:
                raise _staging_unavailable()
            if operation.state != STATE_OPEN:
                raise _fail(INVALID_REQUEST, "This submission is no longer open for validation.")
            if expected_revision != operation.revision:
                raise _fail(REVISION_CONFLICT, "This submission changed; inspect it and validate the current revision.")
            tree = _TreeMeta.parse(operation.tree_metadata)
            uploads = _UploadMeta.parse(operation.upload_metadata)
            evidence = self._inspection_evidence(tree, uploads)
            issues: list[dict[str, str]] = []
            try:
                validate_bytes(self._validation_files(operation.id, tree))
            except SourceError as error:
                issues = [{"path": issue.path, "message": issue.message} for issue in error.issues]
            success = not issues and evidence["transfer_completeness"]["state"] == "complete"
            response = {
                "contract_version": SUBMISSION_CONTRACT_VERSION,
                "submission_id": operation.id,
                "submission_revision": operation.revision,
                "success": success,
                **evidence,
            }
            with self._db.write() as session:
                fresh = session.get(SubmissionOperation, operation.id)
                if fresh is None:
                    raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
                self._check_authority_session(session, fresh, actor, True)
                if fresh.state != STATE_OPEN or fresh.revision != operation.revision:
                    raise _fail(REVISION_CONFLICT, "This submission changed; inspect it and try again.")
                session.merge(SubmissionValidation(
                    operation_id=operation.id, revision=operation.revision,
                    success=int(success), summary=_compact_json({**response, "issues": issues}),
                    created_at=_format_time(_utc(self._now())),
                ))
            return self._inspection_page(response, "issues", issues, operation, actor, "diagnostics")

    def inspect(
        self, actor: SubmissionActor, operation_id: str, *,
        section: str = "", cursor: str = "", limit: int = 0,
        receipt_method: str = "", receipt_request_id: str = "", receipt_cursor: str = "",
    ) -> dict:
        """Return bounded staging metadata or a stored receipt for the submitting actor."""
        self._require_actor(actor)
        operation = self._check_authority(operation_id, actor, payload=False)
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._check_authority(operation_id, actor, payload=False)
            response = self._begin_view(operation, False).as_dict()
            response.pop("replayed", None)
            response.update({"complete": True, "items_total": 0})
            if receipt_method or receipt_request_id or receipt_cursor:
                view = self.read_receipt(actor, operation_id, receipt_method, receipt_request_id)
                with self._db.read() as session:
                    receipt = session.get(SubmissionReceipt, (
                        operation.id, receipt_method, _hash_token(receipt_request_id),
                    ))
                saved = json.loads(receipt.result_metadata or "{}")
                fields = ("version", "app_id", "editable_digest", "deployment_requested",
                          "deployment_operation_id", "transfer_completeness",
                          "original_file_integrity", "app_preservation")
                details = {
                    "method": view.method, "success": view.success,
                    "submission_revision": view.revision, "created_at": _format_time(view.created_at),
                    **{field: saved[field] for field in fields if field in saved},
                }
                if view.error_code:
                    details["error_code"] = view.error_code
                response["receipt"] = self._inspection_page(
                    details, "results", [result.as_dict() for result in view.results],
                    operation, actor, f"receipt:{receipt_method}:{receipt.request_hash}",
                    cursor=receipt_cursor, limit=limit,
                )
                return self._bounded_inspection(response)

            if operation.detail_expired or _receipts_expired(operation, _utc(self._now())):
                response["metadata_unavailable"] = True
                return self._bounded_inspection(response)
            if operation.state == STATE_OPEN:
                self._check_authority(operation_id, actor, payload=True)
            tree = _TreeMeta.parse(operation.tree_metadata)
            uploads = _UploadMeta.parse(operation.upload_metadata)
            section = section or "files"
            if section == "files":
                items = [
                    {"path": item.path, "size": item.size, "sha256": item.sha256}
                    for _, item in sorted(tree.files.items())
                ]
            elif section == "uploads":
                items = [
                    {
                        "upload_id": upload.upload_id, "path": upload.path, "offset": upload.offset,
                        **({"expected_size": upload.expected_size} if upload.expected_size is not None else {}),
                    }
                    for upload in sorted(uploads.uploads.values(), key=lambda value: (value.path, value.upload_id))
                ]
            elif section == "declarations":
                items = [{"path": path} for path in sorted(tree.declarations)]
            elif section == "diagnostics":
                with self._db.read() as session:
                    validation = session.get(SubmissionValidation, (operation.id, operation.revision))
                diagnostics = {
                    **self._inspection_evidence(tree, uploads),
                    "pending_uploads": len(uploads.uploads), "declarations": len(tree.declarations),
                    "occupied_bytes": operation.occupied_bytes, "reserved_bytes": operation.reserved_bytes,
                    "payload_cleanup": operation.payload_cleanup, "validation_total": 0, "validation_complete": True,
                }
                response["diagnostics"] = diagnostics
                if validation is not None:
                    summary = json.loads(validation.summary)
                    paged = self._inspection_page(
                        summary, "issues", summary.get("issues", []),
                        operation, actor, section, cursor=cursor, limit=limit,
                    )
                    diagnostics.update({
                        "validation_success": bool(validation.success),
                        "validation_total": paged["items_total"],
                        "validation_complete": paged["complete"],
                    })
                    response["validation"] = paged
                    for key in ("items_total", "complete", "next_cursor"):
                        if key in paged:
                            response[key] = paged[key]
                elif cursor:
                    raise _fail(INVALID_REQUEST, "That cursor is not valid; start a new page.")
                return self._bounded_inspection(response)
            else:
                raise _fail(INVALID_REQUEST, "Unknown inspection section.")
            return self._inspection_page(
                response, section, items, operation, actor,
                "inventory" if section == "files" else section,
                cursor=cursor, limit=limit, digest=staged_tree_digest(tree.files),
            )

    @staticmethod
    def _inspection_evidence(tree: _TreeMeta, uploads: _UploadMeta) -> dict:
        checked = sum(item.checked_original for item in tree.files.values())
        return {
            "transfer_completeness": {
                "state": "incomplete" if uploads.uploads or tree.declarations.keys() - tree.files.keys() else "complete",
                "basis": "supplied_inventory", "declared_files": len(tree.files) + len(tree.declarations),
                "received_files": len(tree.files), "pending_uploads": len(uploads.uploads),
            },
            "original_file_integrity": {
                "state": ("verified" if checked == len(tree.files) else "partial") if checked else "not_checked",
                "compared_files": checked, "comparison_basis": "client_supplied_hash" if checked else "none",
            },
            "app_preservation": {"state": "not_checked"},
        }

    def _bounded_inspection(self, result: dict) -> dict:
        if self._result_size(_compact_json(result)) > self._limits.tool_result_bytes:
            raise _fail(LIMIT_EXCEEDED, "That response exceeds the configured result budget.")
        return result

    def _inspection_page(
        self, response: dict, field: str, items: list, operation: SubmissionOperation,
        actor: SubmissionActor, kind: str, *, cursor: str = "", limit: int = 0, digest: str = "",
    ) -> dict:
        now = _utc(self._now())
        start = 0
        prefix = f"{operation.revision}|{digest}|" if kind == "inventory" else ""
        if cursor:
            with self._db.read() as session:
                row = session.get(SubmissionCursor, _hash_token(cursor))
            if (
                row is None or row.operation_id != operation.id
                or row.actor_id != actor.user_id or row.workspace_id != actor.workspace_id
                or row.kind != kind or row.revision != operation.revision
                or _parse_time(row.expires_at) <= now or not row.cursor_position.startswith(prefix)
            ):
                raise _fail(INVALID_REQUEST, "That cursor is not valid; start a new page.")
            try:
                start = int(row.cursor_position.removeprefix(prefix))
            except ValueError as error:
                raise _fail(INVALID_REQUEST, "That cursor is not valid; start a new page.") from error
            if not 0 <= start <= len(items):
                raise _fail(INVALID_REQUEST, "That cursor is not valid; start a new page.")
        end = min(len(items), start + min(limit or self._limits.metadata_items, self._limits.metadata_items))
        if end < start:
            raise _fail(INVALID_REQUEST, "The page size must be positive.")
        while True:
            page = {
                **response, field: items[start:end],
                "items_total": len(items), "complete": end == len(items),
            }
            if end < len(items):
                page["next_cursor"] = _CURSOR_HANDLE_SAMPLE
                if field in ("files", "uploads", "declarations"):
                    page["limit_hit"] = True
            if self._result_size(_compact_json(page)) <= self._limits.tool_result_bytes:
                break
            end = start + (end - start) // 2
            if end == start:
                raise _fail(LIMIT_EXCEEDED, "That response exceeds the configured result budget.")
        if end < len(items):
            handle = "cur_" + secrets.token_hex(16)
            with self._db.write() as session:
                fresh = session.get(SubmissionOperation, operation.id)
                if fresh is None:
                    raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
                self._check_authority_session(session, fresh, actor, False)
                if fresh.revision != operation.revision or fresh.state != operation.state:
                    raise _fail(REVISION_CONFLICT, "This submission changed; inspect it and try again.")
                session.add(SubmissionCursor(
                    handle_hash=_hash_token(handle), operation_id=operation.id,
                    actor_id=actor.user_id, workspace_id=actor.workspace_id,
                    kind=kind, revision=operation.revision, cursor_position=prefix + str(end),
                    expires_at=_format_time(now + self._limits.cursor_ttl), created_at=_format_time(now),
                ))
            page["next_cursor"] = handle
        return page

    def _require_actor(self, actor: SubmissionActor) -> None:
        if (
            not actor.can_manage
            or actor.workspace_id == 0
            or actor.user_id == 0
        ):
            raise _fail(NOT_CREATOR, "Missing caller authority.")

    def _load(self, operation_id: str) -> SubmissionOperation:
        with self._db.read() as session:
            operation = session.get(SubmissionOperation, operation_id)
            if operation is None:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            return operation

    def _load_by_request(
        self, session: Session, workspace_id: int, actor_id: int, kind: str, request_hash: str
    ) -> SubmissionOperation | None:
        return session.scalars(
            select(SubmissionOperation).where(
                SubmissionOperation.workspace_id == workspace_id,
                SubmissionOperation.actor_id == actor_id,
                SubmissionOperation.kind == kind,
                SubmissionOperation.request_hash == request_hash,
            )
        ).first()

    def _check_authority(
        self,
        operation_id: str,
        actor: SubmissionActor,
        *,
        payload: bool,
    ) -> SubmissionOperation:
        with self._db.read() as session:
            operation = session.get(SubmissionOperation, operation_id)
            if operation is None:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            self._check_authority_session(session, operation, actor, payload)
            return operation

    def _check_authority_session(
        self,
        session: Session,
        operation: SubmissionOperation,
        actor: SubmissionActor,
        payload: bool,
    ) -> None:
        if (
            operation.workspace_id != actor.workspace_id
            or operation.actor_id != actor.user_id
        ):
            raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
        member = session.get(User, actor.user_id)
        if member is None:
            raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
        if member.workspace_id != operation.workspace_id or is_removed(session, member.id):
            raise _fail(NOT_CREATOR, "Missing caller authority.")
        if not payload:
            return
        now = _utc(self._now())
        if _submission_expired(operation, now):
            raise _fail(
                OPERATION_EXPIRED,
                "This submission expired.",
            )
        app = session.get(App, operation.app_id)
        if (
            app is None
            or app.workspace_id != operation.workspace_id
            or app.deleted_at is not None
        ):
            raise _fail(
                VERSION_CONFLICT,
                "The app changed since this update started. Read the current "
                "source and start a new update.",
            )
        if app.creator_id != actor.user_id and not app.team_editing:
            raise _fail(
                NOT_CREATOR,
                "Only the app creator can change its source unless team editing "
                "is enabled.",
            )
        if operation.base_version != app.current_version:
            raise _fail(
                VERSION_CONFLICT,
                "The app changed since this update started. Read the current "
                "source and start a new update.",
            )
        self._publish_gate(app)

    @staticmethod
    def _publish_gate(app: App) -> None:
        if app.deleted_at is not None or app.desired == "deleted":
            raise _fail(APP_DELETING, "That app is being deleted.")
        if app.state in ("starting", "stopping", "deleting"):
            raise _internal()

    @staticmethod
    def _can_edit(actor: SubmissionActor, app: App | None) -> bool:
        if (
            app is None
            or app.deleted_at is not None
            or app.desired == "deleted"
            or app.workspace_id != actor.workspace_id
            or not actor.can_manage
        ):
            return False
        if actor.operator and app.creator_id != actor.user_id:
            return False
        return app.creator_id == actor.user_id or bool(app.team_editing)

    def _load_app_for_begin(
        self, session: Session, actor: SubmissionActor, app_id: str
    ) -> App:
        app = session.get(App, app_id)
        if (
            app is None
            or app.workspace_id != actor.workspace_id
            or app.deleted_at is not None
        ):
            raise _fail(APP_NOT_FOUND, "That app was not found.")
        self._check_user_workspace(session, actor)
        if not self._can_edit(actor, app):
            raise _fail(
                NOT_CREATOR,
                "Only the app creator can change its source unless team editing "
                "is enabled.",
            )
        return app

    def _validate_target_session(
        self, session: Session, actor: SubmissionActor, app_id: str, base_version: int
    ) -> App:
        app = session.get(App, app_id)
        if (
            app is None
            or app.workspace_id != actor.workspace_id
            or app.deleted_at is not None
        ):
            raise _fail(
                VERSION_CONFLICT,
                "The app changed since this update started. Read the current "
                "source and start a new update.",
            )
        self._check_user_workspace(session, actor)
        if app.creator_id != actor.user_id and not app.team_editing:
            raise _fail(
                NOT_CREATOR,
                "Only the app creator can change its source unless team editing "
                "is enabled.",
            )
        if base_version != app.current_version:
            raise _fail(
                VERSION_CONFLICT,
                "The app changed since this update started. Read the current "
                "source and start a new update.",
            )
        self._publish_gate(app)
        return app

    def _check_user_workspace(
        self, session: Session, actor: SubmissionActor
    ) -> None:
        member = session.get(User, actor.user_id)
        if (
            member is None
            or member.workspace_id != actor.workspace_id
            or is_removed(session, member.id)
        ):
            raise _fail(NOT_CREATOR, "Missing caller authority.")

    # ------------------------------------------------------------------
    # Begin
    # ------------------------------------------------------------------

    def begin(
        self,
        actor: SubmissionActor,
        request: BeginRequest,
        *,
        available_bytes: Callable[[], int] | None = None,
        initial_source: Callable[[], tuple[Sequence[StageFile], str]] | None = None,
        restore_version: int = 0,
    ) -> BeginResult:
        self._require_actor(actor)
        kind = request.kind or KIND_BEGIN
        if kind not in _KINDS:
            raise _fail(INVALID_REQUEST, "Invalid submission kind.")
        if request.mode not in _MODES:
            raise _fail(INVALID_REQUEST, "mode must be full or incremental.")
        if restore_version and (
            kind != KIND_INLINE or request.mode != MODE_FULL
            or not 0 < restore_version <= request.base_version
            or initial_source is None
        ):
            raise _fail(VERSION_CONFLICT, "That version was not found.")
        if not request.app_id:
            raise _fail(INVALID_REQUEST, "An existing app_id is required.")
        if request.request_id == "" or request.request_created_at is None:
            raise _fail(
                INVALID_REQUEST,
                "request_id and request_created_at must be supplied together.",
            )
        _validate_request_id(request.request_id)
        if request.inline_digest and not _valid_sha256(request.inline_digest):
            raise _fail(
                INVALID_REQUEST,
                "inline_digest must be 64 lowercase hex characters.",
            )
        if request.inline_digest and request.mode != MODE_FULL:
            raise _fail(INVALID_REQUEST, "inline_digest requires a full submission.")
        if request.base_digest and not _valid_sha256(request.base_digest):
            raise _fail(
                INVALID_REQUEST,
                "base_digest must be 64 lowercase hex characters.",
            )
        created_at = _parse_instant(request.request_created_at)
        created_ns = created_at.seconds * 1_000_000_000 + created_at.nanoseconds
        request_hash = _hash_token(request.request_id)
        fingerprint_fields = (
            ["restore", request.app_id, restore_version, request.base_version, created_ns]
            if restore_version
            else ["begin", kind, request.app_id, request.mode, request.base_version, created_ns]
        )
        fingerprint = _sha256_hex(_compact_json(fingerprint_fields).encode("utf-8"))

        with self._db.read() as session:
            app = self._load_app_for_begin(session, actor, request.app_id)
            existing = self._load_by_request(
                session, actor.workspace_id, actor.user_id, kind, request_hash
            )
            if existing is None and restore_version:
                revision = session.get(AppRevision, (request.app_id, restore_version))
                if revision is None or revision.source_state == "cleaned":
                    raise _fail(VERSION_CONFLICT, "That version was not found.")

        now = _utc(self._now())
        if existing is not None:
            if existing.request_fingerprint != fingerprint:
                raise _fail(
                    REQUEST_ID_REUSED,
                    "That request ID was already used with different input. Use "
                    "a new request ID.",
                )
            if _receipts_expired(existing, now):
                raise _fail(OPERATION_EXPIRED, "This submission expired.")
            operation = existing
            replayed = True
        else:
            if request.base_version != app.current_version:
                raise _fail(
                    VERSION_CONFLICT,
                    "The app changed since this update started. Read the current "
                    "source and start a new update.",
                )
            self._check_request_window(created_at.to_datetime(), now)
            operation_id = "op_" + secrets.token_hex(16)
            reserved_bytes, reserved_objects = _reserve_for(
                request.mode, self._limits
            )
            initial_tree = _TreeMeta.new(request.mode)
            if request.inline_digest:
                initial_tree.inline_digest = request.inline_digest
            with self._db.write() as session:
                self._check_user_workspace(session, actor)
                existing = self._load_by_request(
                    session, actor.workspace_id, actor.user_id, kind, request_hash
                )
                if existing is not None:
                    if existing.request_fingerprint != fingerprint:
                        raise _fail(
                            REQUEST_ID_REUSED,
                            "That request ID was already used with different "
                            "input. Use a new request ID.",
                        )
                    if _receipts_expired(existing, now):
                        raise _fail(
                            OPERATION_EXPIRED, "This submission expired."
                        )
                    operation = existing
                    replayed = True
                else:
                    self._validate_target_session(
                        session, actor, request.app_id, request.base_version
                    )
                    self._admit_capacity(
                        session,
                        reserved_bytes,
                        reserved_objects,
                        available_bytes=available_bytes,
                    )
                    operation = SubmissionOperation(
                        id=operation_id,
                        workspace_id=actor.workspace_id,
                        actor_id=actor.user_id,
                        kind=kind,
                        app_id=request.app_id,
                        mode=request.mode,
                        base_version=request.base_version,
                        state=STATE_INITIALIZING,
                        revision=0,
                        request_hash=request_hash,
                        request_fingerprint=fingerprint,
                        request_created_at=created_at.rfc3339(),
                        receipt_count=0,
                        receipt_ttl_nanos=_nanoseconds(self._limits.operation_ttl),
                        tree_metadata=initial_tree.to_json()
                        if request.inline_digest
                        else "",
                        upload_metadata="",
                        validation_metadata="",
                        reserved_bytes=reserved_bytes,
                        reserved_objects=reserved_objects,
                        occupied_bytes=0,
                        occupied_objects=0,
                        payload_cleanup=_CLEANUP_PENDING,
                        cleanup_reason="",
                        cleanup_due_at=None,
                        initial_at=_format_time(now),
                        idle_expires_at=_format_time(
                            now + self._limits.staging_idle_ttl
                        ),
                        absolute_expires_at=_format_time(
                            now + self._limits.staging_max_ttl
                        ),
                        terminal_at=None,
                        detail_expired=0,
                        created_at=_format_time(now),
                        updated_at=_format_time(now),
                    )
                    session.add(operation)
                    replayed = False

        replay = replayed
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._load(operation.id)
            if operation.request_fingerprint != fingerprint or operation.app_id != request.app_id:
                raise _fail(REQUEST_ID_REUSED, "That request ID was already used with different input.")
            if _receipts_expired(operation, now):
                raise _fail(OPERATION_EXPIRED, "This submission expired.")
            if request.inline_digest:
                stored = _TreeMeta.parse(operation.tree_metadata)
                if stored.inline_digest and stored.inline_digest != request.inline_digest:
                    raise _fail(
                        REQUEST_ID_REUSED,
                        "That request ID was already used with different input. "
                        "Use a new request ID.",
                    )
            if operation.state == STATE_INITIALIZING:
                try:
                    self._check_authority(operation.id, actor, payload=True)
                    base_files, base_digest = request.base_files, request.base_digest
                    if initial_source is not None:
                        base_files, base_digest = initial_source()
                    self._finish_initialization(
                        operation,
                        base_files,
                        base_digest,
                        restore=restore_version > 0,
                    )
                except SubmissionError as exc:
                    self._classify_initialization_failure(operation, exc)
                    raise
                operation = self._load(operation.id)
            result = self._begin_view(operation, replay)
            self._check_result_budget(result)
            return result

    def _check_request_window(self, created_at: datetime, now: datetime) -> None:
        window = self._limits.request_window
        if now - created_at >= window:
            raise _fail(REQUEST_EXPIRED, "That request is too old to retry.")
        if created_at - now > _FUTURE_SKEW:
            raise _fail(REQUEST_EXPIRED, "That request is too old to retry.")

    def _begin_view(
        self, operation: SubmissionOperation, replayed: bool
    ) -> BeginResult:
        expires = _parse_time(operation.idle_expires_at)
        if expires is None:
            raise _internal()
        return BeginResult(
            operation_id=operation.id,
            app_id=operation.app_id,
            base_version=operation.base_version,
            mode=operation.mode,
            revision=operation.revision,
            state=operation.state,
            expires_at=expires,
            server_time=_utc(self._now()),
            replayed=replayed,
            limits=self.limits,
        )

    def _finish_initialization(
        self,
        operation: SubmissionOperation,
        base_files: Sequence[StageFile | Mapping[str, Any] | tuple[str, bytes]] | None,
        base_digest: str,
        *,
        restore: bool = False,
    ) -> None:
        self._files.remove_operation(operation.id)
        account = _Accounted(2 * OBJECT_OVERHEAD, 2)
        self._account_payload(operation.id, account.bytes, account.objects)
        self._files.ensure_operation(operation.id)

        initial = _TreeMeta.parse(operation.tree_metadata)
        tree = _TreeMeta.new(operation.mode)
        tree.inline_digest = initial.inline_digest
        uploads = _UploadMeta()

        if operation.mode == MODE_INCREMENTAL or restore:
            files = _stage_files(base_files)
            if not files:
                raise _fail(
                    INVALID_REQUEST,
                    "This submission requires the complete editable source.",
                )
            with self._db.read() as session:
                app = session.get(App, operation.app_id)
                if app is None or app.deleted_at is not None:
                    raise _fail(APP_DELETING, "That app is being deleted.")
                if app.current_version != operation.base_version:
                    raise _fail(
                        VERSION_CONFLICT,
                        "The app changed since this update started.",
                    )
            total = 0
            for item in files:
                _validate_staged_path(item.path)
                if len(item.content) > MAX_STAGED_FILE_BYTES:
                    raise _fail(
                        LIMIT_EXCEEDED,
                        "That file exceeds the maximum file size.",
                    )
                total += len(item.content)
                if total > _MAX_TOTAL_BYTES:
                    raise _fail(
                        LIMIT_EXCEEDED,
                        "The base source exceeds the maximum project size.",
                    )
            if base_digest and _source_digest(files) != base_digest:
                raise _fail(
                    VERSION_CONFLICT,
                    "The app changed while the update was starting.",
                )
            add_bytes = sum(
                len(item.content) + OBJECT_OVERHEAD for item in files
            )
            self._account_payload(
                operation.id,
                account.bytes + add_bytes,
                account.objects + len(files),
            )
            for item in files:
                name = self._put_object(operation.id, item.content)
                tree.files[item.path] = _StagedFile(
                    path=item.path,
                    size=len(item.content),
                    sha256=_sha256_hex(item.content),
                    object=name,
                    binary=(
                        item.binary
                        if item.binary is not None
                        else _is_binary_path(item.path)
                    ),
                )
            with self._db.read() as session:
                app = session.get(App, operation.app_id)
                if (
                    app is None
                    or app.deleted_at is not None
                    or app.current_version != operation.base_version
                ):
                    raise _fail(
                        VERSION_CONFLICT,
                        "The app changed while the update was starting.",
                    )
        elif base_files:
            raise _fail(
                INVALID_REQUEST,
                "base_files is only valid for an incremental submission.",
            )

        self._reconcile_accounting(operation.id)
        self._open_submission(
            operation.id,
            operation.actor_id,
            operation.workspace_id,
            tree.to_json(),
            uploads.to_json(),
        )

    def _open_submission(
        self,
        operation_id: str,
        actor_id: int,
        workspace_id: int,
        tree_metadata: str,
        upload_metadata: str,
    ) -> None:
        self._check_metadata_size(tree_metadata, upload_metadata)
        with self._db.write() as session:
            operation = session.get(SubmissionOperation, operation_id)
            if operation is None:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            actor = SubmissionActor(workspace_id, actor_id)
            self._check_authority_session(session, operation, actor, True)
            if operation.state == STATE_OPEN:
                if (
                    operation.tree_metadata == tree_metadata
                    and operation.upload_metadata == upload_metadata
                ):
                    return
                raise _fail(
                    INVALID_REQUEST,
                    "That submission call was not valid for the current state.",
                )
            if operation.state != STATE_INITIALIZING:
                raise _fail(
                    INVALID_REQUEST,
                    "That submission call was not valid for the current state.",
                )
            now = _utc(self._now())
            operation.state = STATE_OPEN
            operation.tree_metadata = tree_metadata
            operation.upload_metadata = upload_metadata
            operation.updated_at = _format_time(now)

    def _classify_initialization_failure(
        self, operation: SubmissionOperation, error: SubmissionError
    ) -> None:
        if error.code == VERSION_CONFLICT:
            target = STATE_CONFLICTED
        elif error.code in (
            NOT_CREATOR,
            APP_DELETING,
            OPERATION_EXPIRED,
        ):
            target = STATE_EXPIRED
        elif error.code in (LIMIT_EXCEEDED, INVALID_REQUEST, VALIDATION_FAILED):
            target = STATE_FAILED
        else:
            return
        try:
            self.terminate(
                operation.id,
                target,
                expected_revision=-1,
                reason="initialization_failed",
                schedule_cleanup=True,
                payload_ref=operation.id,
            )
        except SubmissionError:
            pass

    # ------------------------------------------------------------------
    # Write
    # ------------------------------------------------------------------

    def write(self, actor: SubmissionActor, request: WriteRequest) -> WriteResult:
        self._require_actor(actor)
        _validate_request_id(request.request_id)
        if request.expected_revision < 0:
            raise _fail(
                INVALID_REQUEST, "A nonnegative submission_revision is required."
            )
        changes = [_coerce_change(item) for item in request.changes]
        fingerprint = _write_fingerprint(
            request.operation_id, request.expected_revision, changes
        )
        request_hash = _hash_token(request.request_id)

        operation = self._check_authority(
            request.operation_id, actor, payload=False
        )
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._load(operation.id)
            self._check_authority(
                operation.id,
                actor,
                payload=False,
            )
            now = _utc(self._now())
            if operation.state in _RESOLVED_STATES and _receipts_expired(
                operation, now
            ):
                raise _fail(OPERATION_EXPIRED, "This submission expired.")

            receipt = self._receipt_at(
                operation.id, _METHOD_WRITE, request_hash, now
            )
            if receipt is not None:
                return self._replay_write(
                    operation, receipt, fingerprint, request.request_id
                )

            if operation.state == STATE_INITIALIZING:
                raise _staging_unavailable()
            if operation.state != STATE_OPEN:
                raise _fail(
                    INVALID_REQUEST,
                    "This submission is no longer open for changes.",
                )
            if _submission_expired(operation, now):
                raise _fail(OPERATION_EXPIRED, "This submission expired.")
            if request.expected_revision != operation.revision:
                return self._reject_write(
                    operation,
                    request_hash,
                    fingerprint,
                    request.request_id,
                    _fail(
                        REVISION_CONFLICT,
                        "This submission changed; inspect it and retry with the "
                        "current revision.",
                    ),
                )

            try:
                self._check_authority(operation.id, actor, payload=True)
            except SubmissionError as exc:
                if exc.code == VERSION_CONFLICT:
                    self._conflict_staged(operation)
                raise

            wire = _compact_json(
                {
                    "submission_id": request.operation_id,
                    "submission_revision": request.expected_revision,
                    "request_id": request.request_id,
                    "changes": [change.as_dict() for change in changes],
                }
            )
            if len(wire.encode("utf-8")) > self._limits.tool_input_bytes:
                return self._reject_write(
                    operation,
                    request_hash,
                    fingerprint,
                    request.request_id,
                    _fail(
                        LIMIT_EXCEEDED,
                        "This call's serialized input exceeds the configured "
                        "input size; divide it into smaller calls.",
                    ),
                )

            parsed = self._parse_changes(changes)
            tree = _TreeMeta.parse(operation.tree_metadata)
            uploads = _UploadMeta.parse(operation.upload_metadata)
            if tree.mutations + len(parsed) > self._limits.max_mutations:
                return self._reject_write(
                    operation,
                    request_hash,
                    fingerprint,
                    request.request_id,
                    _fail(
                        LIMIT_EXCEEDED,
                        "This submission has reached its maximum number of changes.",
                    ),
                )
            self._check_batch_conflicts(tree, uploads, parsed)
            self._write_ack_preflight(
                operation, operation.revision + 1, len(parsed), request.request_id
            )

            tree.mutations += len(parsed)
            old_referenced = tree.referenced_objects() | uploads.referenced_objects()
            account = _Accounted(
                operation.occupied_bytes, operation.occupied_objects
            )
            attempt: list[str] = []
            results: list[ChangeResult] = []
            for change in parsed:
                try:
                    results.append(
                        self._apply_change(
                            operation, tree, uploads, change, account, attempt
                        )
                    )
                except SubmissionError as exc:
                    self._rollback_attempt(operation.id, attempt)
                    return self._reject_write(
                        operation,
                        request_hash,
                        fingerprint,
                        request.request_id,
                        exc,
                    )

            tree_json = tree.to_json()
            upload_json = uploads.to_json()
            try:
                self._reconcile_accounting(operation.id)
            except SubmissionError:
                self._rollback_attempt(operation.id, attempt)
                raise
            actual = self._files.ownership(operation.id)
            account = _Accounted(actual.bytes, actual.objects)

            try:
                mutation = self._commit_mutation(
                    operation,
                    actor,
                    request,
                    request_hash,
                    fingerprint,
                    tree_json,
                    upload_json,
                    results,
                    account,
                )
            except SubmissionError:
                self._rollback_attempt(operation.id, attempt)
                raise
            if mutation.replayed:
                return self._replay_write(
                    operation, mutation.receipt, fingerprint, request.request_id
                )

            new_referenced = tree.referenced_objects() | uploads.referenced_objects()
            obsolete = (old_referenced | set(attempt)) - new_referenced
            if self._cleanup_objects(operation.id, obsolete):
                try:
                    self._reconcile_accounting(operation.id)
                except SubmissionError:
                    pass
            return self._budget_write_result(
                operation,
                mutation.receipt,
                results,
                mutation.operation.state,
                False,
                request.request_id,
            )

    def _parse_changes(self, changes: Sequence[Change]) -> list[_ParsedChange]:
        if not changes:
            raise _fail(
                INVALID_REQUEST, "A write must include at least one change."
            )
        if len(changes) > self._limits.metadata_items:
            raise _fail(
                LIMIT_EXCEEDED,
                f"Too many changes in one call; the limit is "
                f"{self._limits.metadata_items}.",
            )
        total_decoded = 0
        parsed: list[_ParsedChange] = []
        for change in changes:
            _validate_change_shape(change)
            decoded = b""
            if change.type in ("put_file", "write_chunk"):
                decoded = _decode_content(change.content, change.encoding)
                total_decoded += len(decoded)
            elif change.type == "patch_file":
                total_decoded += sum(
                    len(item.old) + len(item.new) for item in change.replacements
                )
            if total_decoded > self._limits.transfer_bytes:
                raise _fail(
                    LIMIT_EXCEEDED,
                    "This call exceeds the transfer limit of "
                    f"{self._limits.transfer_bytes} decoded bytes; divide it "
                    "into smaller calls.",
                )
            parsed.append(_ParsedChange(change, decoded))
        return parsed

    @staticmethod
    def _check_batch_conflicts(
        tree: _TreeMeta,
        uploads: _UploadMeta,
        parsed: Sequence[_ParsedChange],
    ) -> None:
        seen_paths: set[str] = set()
        seen_uploads: set[str] = set()
        for item in parsed:
            change = item.change
            if change.type in ("write_chunk", "cancel_file"):
                if change.upload_id in seen_uploads:
                    raise _fail(
                        INVALID_REQUEST,
                        "A change repeats the same upload in one call.",
                    )
                seen_uploads.add(change.upload_id)
                upload = uploads.uploads.get(change.upload_id)
                path = upload.path if upload is not None else ""
                if path:
                    if path in seen_paths:
                        raise _fail(
                            INVALID_REQUEST,
                            "A change repeats the same file path in one call.",
                        )
                    seen_paths.add(path)
                continue
            if not change.path:
                continue
            if change.path in seen_paths:
                raise _fail(
                    INVALID_REQUEST,
                    "A change repeats the same file path in one call.",
                )
            seen_paths.add(change.path)

    def _apply_change(
        self,
        operation: SubmissionOperation,
        tree: _TreeMeta,
        uploads: _UploadMeta,
        parsed: _ParsedChange,
        account: _Accounted,
        attempt: list[str],
    ) -> ChangeResult:
        change = parsed.change
        if change.type == "declare_file":
            return self._apply_declare(tree, uploads, change)
        if change.type == "put_file":
            return self._apply_put(operation, tree, uploads, parsed, account, attempt)
        if change.type == "open_file":
            return self._apply_open(tree, uploads, change)
        if change.type == "write_chunk":
            return self._apply_chunk(
                operation, tree, uploads, parsed, account, attempt
            )
        if change.type == "cancel_file":
            return self._apply_cancel(tree, uploads, change)
        if change.type == "delete_file":
            return self._apply_delete(tree, uploads, change)
        if change.type == "patch_file":
            return self._apply_patch(
                operation, tree, uploads, change, account, attempt
            )
        raise _fail(INVALID_REQUEST, "Unknown change type.")

    @staticmethod
    def _apply_declare(
        tree: _TreeMeta, uploads: _UploadMeta, change: Change
    ) -> ChangeResult:
        if tree.mode != MODE_FULL:
            raise _fail(
                INVALID_REQUEST,
                "declare_file is only valid for a full submission.",
            )
        _validate_writable_path(change.path)
        if change.path in uploads.paths:
            raise _fail(
                UPLOAD_INCOMPLETE,
                "That file already has an unfinished upload.",
            )
        if change.path in tree.files:
            raise _fail(
                INVALID_REQUEST, "That file is already complete."
            )
        existing = tree.declarations.get(change.path)
        if existing is not None:
            if not SubmissionService._same_assertion(
                existing, change.expected_size, change.expected_sha256
            ):
                raise _fail(
                    INVALID_REQUEST,
                    "This file's declared expected size or hash cannot change "
                    "without removing the intent first.",
                )
            return ChangeResult(type="declare_file", path=change.path)
        tree.declarations[change.path] = _Declaration(
            expected_size=change.expected_size,
            expected_sha256=change.expected_sha256,
            binary=_is_binary_path(change.path),
        )
        return ChangeResult(type="declare_file", path=change.path)

    def _apply_put(
        self,
        operation: SubmissionOperation,
        tree: _TreeMeta,
        uploads: _UploadMeta,
        parsed: _ParsedChange,
        account: _Accounted,
        attempt: list[str],
    ) -> ChangeResult:
        change = parsed.change
        _validate_writable_path(change.path)
        if change.path in uploads.paths:
            raise _fail(
                UPLOAD_INCOMPLETE,
                "That file already has an unfinished upload.",
            )
        if len(parsed.decoded) > MAX_STAGED_FILE_BYTES:
            raise _fail(
                LIMIT_EXCEEDED, "That file exceeds the maximum file size."
            )
        if has_private_key_header(parsed.decoded):
            raise _credential_file(change.path)
        expected = self._resolve_expected(
            tree, change.path, change.expected_size, change.expected_sha256
        )
        digest = _sha256_hex(parsed.decoded)
        self._check_expected(expected, len(parsed.decoded), digest)
        name = self._put_charged(
            operation, account, attempt, parsed.decoded
        )
        tree.files[change.path] = _StagedFile(
            path=change.path,
            size=len(parsed.decoded),
            sha256=digest,
            object=name,
            binary=_is_binary_path(change.path),
            checked_original=bool(expected.sha256),
        )
        tree.declarations.pop(change.path, None)
        return ChangeResult(
            type="put_file",
            path=change.path,
            size=len(parsed.decoded),
            sha256=digest,
            checked_original=bool(expected.sha256),
        )

    @staticmethod
    def _apply_open(
        tree: _TreeMeta, uploads: _UploadMeta, change: Change
    ) -> ChangeResult:
        _validate_writable_path(change.path)
        if change.path in uploads.paths:
            raise _fail(
                UPLOAD_INCOMPLETE,
                "That file already has an unfinished upload.",
            )
        expected = SubmissionService._resolve_expected(
            tree, change.path, change.expected_size, change.expected_sha256
        )
        upload_id = "up_" + secrets.token_hex(16)
        upload = _StagedUpload(
            upload_id=upload_id,
            path=change.path,
            offset=0,
            expected_size=expected.size,
            expected_sha256=expected.sha256,
            binary=_is_binary_path(change.path),
        )
        uploads.uploads[upload_id] = upload
        uploads.paths[change.path] = upload_id
        if change.path not in tree.declarations:
            tree.declarations[change.path] = _Declaration(
                expected_size=expected.size,
                expected_sha256=expected.sha256,
                binary=upload.binary,
            )
            upload.owns_declaration = True
        return ChangeResult(
            type="open_file", path=change.path, upload_id=upload_id
        )

    def _apply_chunk(
        self,
        operation: SubmissionOperation,
        tree: _TreeMeta,
        uploads: _UploadMeta,
        parsed: _ParsedChange,
        account: _Accounted,
        attempt: list[str],
    ) -> ChangeResult:
        change = parsed.change
        upload = uploads.uploads.get(change.upload_id)
        if upload is None:
            raise _fail(UPLOAD_NOT_FOUND, "That upload was not found.")
        if change.offset is None or change.offset != upload.offset:
            raise _fail(
                UPLOAD_OFFSET_CONFLICT,
                f"That chunk does not start at the acknowledged offset "
                f"{upload.offset}.",
            )
        if (
            upload.expected_size is not None
            and upload.offset + len(parsed.decoded) > upload.expected_size
        ):
            raise _fail(
                FILE_HASH_MISMATCH, "That upload exceeds its expected size."
            )
        if upload.offset + len(parsed.decoded) > MAX_STAGED_FILE_BYTES:
            raise _fail(
                LIMIT_EXCEEDED, "That file exceeds the maximum file size."
            )
        name = self._put_charged(operation, account, attempt, parsed.decoded)
        upload.objects.append(
            _UploadChunk(name, len(parsed.decoded), _sha256_hex(parsed.decoded))
        )
        upload.offset += len(parsed.decoded)
        result = ChangeResult(
            type="write_chunk",
            upload_id=change.upload_id,
            next_offset=upload.offset,
        )
        if not change.complete:
            return result
        assembled = self._assemble_upload(operation.id, upload)
        if has_private_key_header(assembled):
            raise _credential_file(upload.path)
        digest = _sha256_hex(assembled)
        if upload.expected_size is not None and len(assembled) != upload.expected_size:
            raise _fail(
                FILE_HASH_MISMATCH,
                "The completed file size does not match expected_size.",
            )
        if upload.expected_sha256 and digest != upload.expected_sha256:
            raise _fail(
                FILE_HASH_MISMATCH,
                "The completed file hash does not match expected_sha256.",
            )
        final = self._put_charged(operation, account, attempt, assembled)
        tree.files[upload.path] = _StagedFile(
            path=upload.path,
            size=len(assembled),
            sha256=digest,
            object=final,
            binary=upload.binary,
            checked_original=bool(upload.expected_sha256),
        )
        tree.declarations.pop(upload.path, None)
        uploads.uploads.pop(change.upload_id, None)
        uploads.paths.pop(upload.path, None)
        result.complete = True
        result.size = len(assembled)
        result.sha256 = digest
        result.checked_original = bool(upload.expected_sha256)
        return result

    @staticmethod
    def _apply_cancel(
        tree: _TreeMeta, uploads: _UploadMeta, change: Change
    ) -> ChangeResult:
        upload = uploads.uploads.get(change.upload_id)
        if upload is None:
            raise _fail(UPLOAD_NOT_FOUND, "That upload was not found.")
        if upload.owns_declaration:
            tree.declarations.pop(upload.path, None)
        uploads.uploads.pop(change.upload_id, None)
        uploads.paths.pop(upload.path, None)
        return ChangeResult(type="cancel_file", upload_id=change.upload_id)

    @staticmethod
    def _apply_delete(
        tree: _TreeMeta, uploads: _UploadMeta, change: Change
    ) -> ChangeResult:
        _validate_change_path(change.path)
        if change.path in uploads.paths:
            raise _fail(
                UPLOAD_INCOMPLETE,
                "That file has an unfinished upload; cancel it first.",
            )
        staged = tree.files.get(change.path)
        if staged is not None:
            if not change.expected_sha256:
                raise _fail(
                    INVALID_REQUEST,
                    "Deleting a complete file requires its expected_sha256.",
                )
            if change.expected_sha256 != staged.sha256:
                raise _fail(
                    FILE_HASH_MISMATCH,
                    "The file hash does not match expected_sha256.",
                )
            tree.files.pop(change.path, None)
            tree.declarations.pop(change.path, None)
            return ChangeResult(
                type="delete_file",
                path=change.path,
                size=staged.size,
                sha256=staged.sha256,
            )
        if change.path in tree.declarations:
            tree.declarations.pop(change.path, None)
            return ChangeResult(type="delete_file", path=change.path)
        raise _fail(
            FILE_NOT_FOUND, "That file was not found in the staging tree."
        )

    def _apply_patch(
        self,
        operation: SubmissionOperation,
        tree: _TreeMeta,
        uploads: _UploadMeta,
        change: Change,
        account: _Accounted,
        attempt: list[str],
    ) -> ChangeResult:
        _validate_writable_path(change.path)
        if change.path in uploads.paths:
            raise _fail(
                UPLOAD_INCOMPLETE,
                "That file has an unfinished upload; cancel it first.",
            )
        staged = tree.files.get(change.path)
        if staged is None:
            raise _fail(
                FILE_NOT_FOUND, "That file was not found in the staging tree."
            )
        if staged.sha256 != change.expected_sha256:
            raise _fail(
                FILE_HASH_MISMATCH,
                "The file changed; read it again and patch the current hash.",
            )
        stored = self._read_file(operation.id, staged)
        try:
            updated = stored.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _fail(
                INVALID_REQUEST,
                "Only UTF-8 text files can be patched; replace binary files "
                "with an upload.",
            ) from exc
        for replacement in change.replacements:
            occurrences = _overlapping_count(updated, replacement.old)
            if occurrences == 0:
                raise _fail(
                    PATCH_MISSING,
                    "A patch target was not found in the current file.",
                )
            if occurrences > 1:
                raise _fail(
                    PATCH_AMBIGUOUS,
                    "A patch target matches more than once; include more context.",
                )
            index = updated.find(replacement.old)
            updated = (
                updated[:index] + replacement.new + updated[index + len(replacement.old) :]
            )
        out = updated.encode("utf-8")
        if len(out) > MAX_STAGED_FILE_BYTES:
            raise _fail(
                LIMIT_EXCEEDED, "That file exceeds the maximum file size."
            )
        if has_private_key_header(out):
            raise _credential_file(change.path)
        name = self._put_charged(operation, account, attempt, out)
        digest = _sha256_hex(out)
        tree.files[change.path] = _StagedFile(
            path=change.path,
            size=len(out),
            sha256=digest,
            object=name,
            binary=staged.binary,
        )
        return ChangeResult(
            type="patch_file", path=change.path, size=len(out), sha256=digest
        )

    @staticmethod
    def _same_assertion(
        declaration: _Declaration, size: int | None, sha256: str
    ) -> bool:
        if (
            size is not None
            and declaration.expected_size is not None
            and size != declaration.expected_size
        ):
            return False
        if (
            sha256
            and declaration.expected_sha256
            and sha256 != declaration.expected_sha256
        ):
            return False
        return True

    @staticmethod
    def _resolve_expected(
        tree: _TreeMeta, path: str, size: int | None, sha256: str
    ) -> "_Expected":
        declaration = tree.declarations.get(path)
        if declaration is not None:
            if (
                size is not None
                and declaration.expected_size is not None
                and size != declaration.expected_size
            ):
                raise _fail(
                    INVALID_REQUEST,
                    "This file's expected size was already declared and cannot "
                    "change.",
                )
            if (
                sha256
                and declaration.expected_sha256
                and sha256 != declaration.expected_sha256
            ):
                raise _fail(
                    INVALID_REQUEST,
                    "This file's expected hash was already declared and cannot "
                    "change.",
                )
            if size is None:
                size = declaration.expected_size
            if not sha256:
                sha256 = declaration.expected_sha256
        return _Expected(size, sha256)

    @staticmethod
    def _check_expected(expected: "_Expected", size: int, sha256: str) -> None:
        if expected.size is not None and expected.size != size:
            raise _fail(
                FILE_HASH_MISMATCH,
                "The file size does not match expected_size.",
            )
        if expected.sha256 and expected.sha256 != sha256:
            raise _fail(
                FILE_HASH_MISMATCH,
                "The file hash does not match expected_sha256.",
            )

    def _put_charged(
        self,
        operation: SubmissionOperation,
        account: _Accounted,
        attempt: list[str],
        data: bytes,
    ) -> str:
        self._account_payload(
            operation.id,
            account.bytes + len(data) + OBJECT_OVERHEAD,
            account.objects + 1,
        )
        account.bytes += len(data) + OBJECT_OVERHEAD
        account.objects += 1
        name = self._put_object(operation.id, data)
        attempt.append(name)
        return name

    def _put_object(self, operation_id: str, data: bytes) -> str:
        try:
            name, _ = self._files.put_reader(operation_id, data)
            return name
        except SubmissionFileError as exc:
            raise self._translate_file_error(exc) from exc

    def _read_file(self, operation_id: str, staged: _StagedFile) -> bytes:
        if not staged.object or not staged.sha256 or staged.size < 0:
            raise _corrupt_staged()
        try:
            data = self._files.read_bounded(
                operation_id, staged.object, staged.size
            )
        except SubmissionFileError as exc:
            raise self._translate_file_error(exc) from exc
        if _sha256_hex(data) != staged.sha256:
            raise _corrupt_staged()
        return data

    def _assemble_upload(
        self, operation_id: str, upload: _StagedUpload
    ) -> bytes:
        if upload.offset < 0 or upload.offset > MAX_STAGED_FILE_BYTES:
            raise _corrupt_staged()
        parts: list[bytes] = []
        total = 0
        for chunk in upload.objects:
            if not chunk.sha256:
                raise _corrupt_staged()
            try:
                part = self._files.read_bounded(
                    operation_id, chunk.object, chunk.size
                )
            except SubmissionFileError as exc:
                raise self._translate_file_error(exc) from exc
            if _sha256_hex(part) != chunk.sha256:
                raise _corrupt_staged()
            total += len(part)
            if total > upload.offset or total > MAX_STAGED_FILE_BYTES:
                raise _corrupt_staged()
            parts.append(part)
        if total != upload.offset:
            raise _corrupt_staged()
        return b"".join(parts)

    @staticmethod
    def _translate_file_error(error: SubmissionFileError) -> SubmissionError:
        return SubmissionError(
            error.code,
            error.message,
            retryable=error.retryable,
        )

    def _rollback_attempt(self, operation_id: str, attempt: Sequence[str]) -> None:
        if self._cleanup_objects(operation_id, attempt):
            try:
                self._reconcile_accounting(operation_id)
            except SubmissionError:
                pass

    def _cleanup_objects(
        self, operation_id: str, names: Iterable[str]
    ) -> bool:
        success = True
        for name in names:
            try:
                self._files.remove(operation_id, name)
            except SubmissionFileError:
                success = False
        return success

    # ------------------------------------------------------------------
    # Accounting
    # ------------------------------------------------------------------

    def _account_payload(
        self, operation_id: str, occupied_bytes: int, occupied_objects: int
    ) -> None:
        if operation_id == "" or occupied_bytes < 0 or occupied_objects < 0:
            raise _fail(INVALID_REQUEST, "Invalid submission accounting.")
        with self._db.write() as session:
            operation = session.get(SubmissionOperation, operation_id)
            if operation is None:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            if operation.state in _ACTIVE_STATES:
                if (
                    occupied_bytes > operation.reserved_bytes
                    or occupied_objects > operation.reserved_objects
                ):
                    raise _fail(
                        STAGING_UNAVAILABLE,
                        "Easley is temporarily unable to stage that change. Try "
                        "again shortly.",
                        retryable=True,
                    )
            operation.occupied_bytes = occupied_bytes
            operation.occupied_objects = occupied_objects
            operation.updated_at = _format_time(_utc(self._now()))

    def _reconcile_accounting(self, operation_id: str) -> None:
        actual = self._files.ownership(operation_id)
        try:
            self._files.sync_owned(operation_id)
        except SubmissionFileError as exc:
            raise self._translate_file_error(exc) from exc
        self._account_payload(operation_id, actual.bytes, actual.objects)

    def _admit_capacity(
        self,
        session: Session,
        add_bytes: int,
        add_objects: int,
        *,
        available_bytes: Callable[[], int] | None,
    ) -> None:
        limits = self._limits
        if add_bytes < 0 or add_objects < 0:
            raise _fail(INVALID_REQUEST, "Invalid submission accounting.")
        active = session.scalar(
            select(func.count())
            .select_from(SubmissionOperation)
            .where(
                SubmissionOperation.state.in_(
                    (
                        STATE_INITIALIZING,
                        STATE_OPEN,
                        STATE_FINALIZING,
                        STATE_RECOVERY_REQUIRED,
                    )
                )
            )
        ) or 0
        max_usage = case(
            (
                SubmissionOperation.reserved_bytes
                > SubmissionOperation.occupied_bytes,
                SubmissionOperation.reserved_bytes,
            ),
            else_=SubmissionOperation.occupied_bytes,
        )
        max_object_usage = case(
            (
                SubmissionOperation.reserved_objects
                > SubmissionOperation.occupied_objects,
                SubmissionOperation.reserved_objects,
            ),
            else_=SubmissionOperation.occupied_objects,
        )
        in_use_bytes = session.scalar(
            select(func.coalesce(func.sum(max_usage), 0)).where(
                SubmissionOperation.payload_cleanup != _CLEANUP_COMPLETE
            )
        ) or 0
        in_use_objects = session.scalar(
            select(func.coalesce(func.sum(max_object_usage), 0)).where(
                SubmissionOperation.payload_cleanup != _CLEANUP_COMPLETE
            )
        ) or 0
        outstanding_reserved = session.scalar(
            select(func.coalesce(func.sum(SubmissionOperation.reserved_bytes), 0))
            .where(SubmissionOperation.payload_cleanup != _CLEANUP_COMPLETE)
        ) or 0
        if (
            limits.max_active_operations > 0
            and active >= limits.max_active_operations
        ):
            raise _fail(
                STAGING_UNAVAILABLE,
                "Easley is temporarily unable to stage that change. Try again "
                "shortly.",
                retryable=True,
            )
        if limits.staging_bytes > 0 and (
            add_bytes > limits.staging_bytes
            or in_use_bytes > limits.staging_bytes - add_bytes
        ):
            raise _fail(
                STAGING_UNAVAILABLE,
                "Easley is temporarily unable to stage that change. Try again "
                "shortly.",
                retryable=True,
            )
        if limits.staging_inodes > 0 and (
            add_objects > limits.staging_inodes
            or in_use_objects > limits.staging_inodes - add_objects
        ):
            raise _fail(
                STAGING_UNAVAILABLE,
                "Easley is temporarily unable to stage that change. Try again "
                "shortly.",
                retryable=True,
            )
        measure = (
            available_bytes
            if available_bytes is not None
            else self._available_bytes
        )
        try:
            available = (
                measure() if measure is not None else shutil.disk_usage(self._files.root).free
            )
        except Exception as exc:
            raise _staging_unavailable() from exc
        if (
            not isinstance(available, int)
            or isinstance(available, bool)
            or available < 0
        ):
            raise _staging_unavailable()
        if available < outstanding_reserved + add_bytes + limits.min_free_bytes:
            raise _staging_unavailable()

    # ------------------------------------------------------------------
    # Mutation receipts
    # ------------------------------------------------------------------

    @staticmethod
    def _check_metadata_size(*documents: str) -> None:
        for document in documents:
            if len(document.encode("utf-8")) > _MAX_METADATA_BYTES:
                raise _fail(
                    LIMIT_EXCEEDED,
                    "That call exceeds a configured limit. Divide it into "
                    "smaller calls.",
                )

    @staticmethod
    def _check_submission_key(request_hash: str, fingerprint: str) -> None:
        if len(request_hash) > _MAX_KEY_BYTES or len(fingerprint) > _MAX_KEY_BYTES:
            raise _fail(INVALID_REQUEST, "Invalid submission key.")

    def _receipt_at(
        self,
        operation_id: str,
        method: str,
        request_hash: str,
        now: datetime,
    ) -> SubmissionReceipt | None:
        with self._db.read() as session:
            receipt = session.get(
                SubmissionReceipt, (operation_id, method, request_hash)
            )
            if receipt is None:
                return None
            operation = session.get(SubmissionOperation, operation_id)
            if operation is None:
                expires = _parse_time(receipt.expires_at)
                if expires is not None and now >= expires:
                    return None
                return receipt
            if operation.state in _ACTIVE_STATES or operation.state in _UNRESOLVED_STATES:
                return receipt
            deadline = _receipt_deadline(operation)
            if deadline is not None:
                return receipt if now < deadline else None
            expires = _parse_time(receipt.expires_at)
            return None if expires is not None and now >= expires else receipt

    def _commit_mutation(
        self,
        operation: SubmissionOperation,
        actor: SubmissionActor,
        request: WriteRequest,
        request_hash: str,
        fingerprint: str,
        tree_metadata: str,
        upload_metadata: str,
        results: Sequence[ChangeResult],
        account: _Accounted,
    ) -> _MutationResult:
        self._check_metadata_size(tree_metadata, upload_metadata)
        self._check_submission_key(request_hash, fingerprint)
        metadata = _compact_json(
            {
                "results": [result.as_dict() for result in results],
                "state": STATE_OPEN,
            }
        )
        self._check_metadata_size(metadata)
        now = _utc(self._now())
        with self._db.write() as session:
            fresh = session.get(SubmissionOperation, operation.id)
            if fresh is None:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            self._check_authority_session(session, fresh, actor, False)
            if (
                request_hash
                and fresh.state in _RESOLVED_STATES
                and _receipts_expired(fresh, now)
            ):
                raise _fail(OPERATION_EXPIRED, "This submission expired.")
            existing = session.get(
                SubmissionReceipt,
                (fresh.id, _METHOD_WRITE, request_hash),
            )
            if existing is not None:
                if existing.fingerprint != fingerprint:
                    raise _fail(
                        REQUEST_ID_REUSED,
                        "That request ID was already used with different input. "
                        "Use a new request ID.",
                    )
                if self._receipt_retention_valid(fresh, existing, now):
                    return _MutationResult(existing, fresh, True)
            self._check_authority_session(session, fresh, actor, True)
            if fresh.state != STATE_OPEN:
                raise _fail(
                    INVALID_REQUEST,
                    "That submission call was not valid for the current state.",
                )
            if request.expected_revision != fresh.revision:
                raise _fail(
                    REVISION_CONFLICT,
                    "This submission changed; inspect it and retry with the "
                    "current revision.",
                )
            new_bytes = max(fresh.occupied_bytes, account.bytes)
            new_objects = max(fresh.occupied_objects, account.objects)
            if (
                new_bytes > fresh.reserved_bytes
                or new_objects > fresh.reserved_objects
            ):
                raise _fail(
                    STAGING_UNAVAILABLE,
                    "Easley is temporarily unable to stage that change. Try "
                    "again shortly.",
                    retryable=True,
                )
            if (
                request_hash
                and self._limits.max_mutations > 0
                and fresh.receipt_count >= self._limits.max_mutations
            ):
                raise _fail(
                    LIMIT_EXCEEDED,
                    "That call exceeds a configured limit. Divide it into "
                    "smaller calls.",
                )
            new_revision = fresh.revision + 1
            idle = now + self._limits.staging_idle_ttl
            absolute = _parse_time(fresh.absolute_expires_at)
            if absolute is not None and idle > absolute:
                idle = absolute
            receipt = SubmissionReceipt(
                operation_id=fresh.id,
                method=_METHOD_WRITE,
                request_hash=request_hash,
                fingerprint=fingerprint,
                success=1,
                error_code="",
                revision=new_revision,
                result_metadata=metadata,
                created_at=_format_time(now),
                expires_at=_format_time(now + _operation_receipt_ttl(fresh)),
            )
            fresh.tree_metadata = tree_metadata
            fresh.upload_metadata = upload_metadata
            fresh.revision = new_revision
            fresh.occupied_bytes = new_bytes
            fresh.occupied_objects = new_objects
            fresh.idle_expires_at = _format_time(idle)
            fresh.receipt_count += 1
            fresh.updated_at = _format_time(now)
            session.add(receipt)
            return _MutationResult(receipt, fresh, False)

    @staticmethod
    def _receipt_retention_valid(
        operation: SubmissionOperation,
        receipt: SubmissionReceipt,
        now: datetime,
    ) -> bool:
        if operation.state in _ACTIVE_STATES or operation.state in _UNRESOLVED_STATES:
            return True
        deadline = _receipt_deadline(operation)
        if deadline is not None:
            return now < deadline
        expires = _parse_time(receipt.expires_at)
        return expires is None or now < expires

    def _record_rejection(
        self,
        operation: SubmissionOperation,
        method: str,
        request_hash: str,
        fingerprint: str,
        error_code: str,
        metadata: str,
        now: datetime,
    ) -> _MutationResult:
        self._check_metadata_size(metadata)
        self._check_submission_key(request_hash, fingerprint)
        with self._db.write() as session:
            fresh = session.get(SubmissionOperation, operation.id)
            if fresh is None:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            self._check_authority_session(session, fresh, SubmissionActor(
                fresh.workspace_id, fresh.actor_id
            ), False)
            if (
                request_hash
                and fresh.state in _RESOLVED_STATES
                and _receipts_expired(fresh, now)
            ):
                raise _fail(OPERATION_EXPIRED, "This submission expired.")
            existing = session.get(
                SubmissionReceipt, (fresh.id, method, request_hash)
            )
            if existing is not None:
                if existing.fingerprint != fingerprint:
                    raise _fail(
                        REQUEST_ID_REUSED,
                        "That request ID was already used with different input. "
                        "Use a new request ID.",
                    )
                if self._receipt_retention_valid(fresh, existing, now):
                    return _MutationResult(existing, fresh, True)
            if fresh.state not in _ACTIVE_STATES:
                raise _fail(
                    INVALID_REQUEST,
                    "That submission call was not valid for the current state.",
                )
            if (
                request_hash
                and self._limits.max_mutations > 0
                and fresh.receipt_count >= self._limits.max_mutations
            ):
                raise _fail(
                    LIMIT_EXCEEDED,
                    "That call exceeds a configured limit. Divide it into "
                    "smaller calls.",
                )
            receipt = SubmissionReceipt(
                operation_id=fresh.id,
                method=method,
                request_hash=request_hash,
                fingerprint=fingerprint,
                success=0,
                error_code=error_code,
                revision=fresh.revision,
                result_metadata=metadata,
                created_at=_format_time(now),
                expires_at=_format_time(now + _operation_receipt_ttl(fresh)),
            )
            fresh.receipt_count += 1
            fresh.updated_at = _format_time(now)
            session.add(receipt)
            return _MutationResult(receipt, fresh, False)

    def _reject_write(
        self,
        operation: SubmissionOperation,
        request_hash: str,
        fingerprint: str,
        request_id: str,
        error: SubmissionError,
    ) -> WriteResult:
        if error.retryable:
            raise error
        metadata = _compact_json({"code": error.code, "message": error.message})
        try:
            outcome = self._record_rejection(
                operation,
                _METHOD_WRITE,
                request_hash,
                fingerprint,
                error.code,
                metadata,
                _utc(self._now()),
            )
        except SubmissionError as exc:
            if exc.code == REQUEST_ID_REUSED:
                raise
            raise
        if outcome.receipt.success:
            return self._replay_write(
                operation, outcome.receipt, fingerprint, request_id
            )
        raise self._rejection_from_receipt(outcome.receipt, operation.id)

    def _rejection_from_receipt(
        self, receipt: SubmissionReceipt, operation_id: str
    ) -> SubmissionError:
        code = receipt.error_code
        message = ""
        try:
            meta = json.loads(receipt.result_metadata)
        except (TypeError, ValueError):
            meta = {}
        if isinstance(meta, Mapping):
            code = code or str(meta.get("code", ""))
            message = str(meta.get("message", ""))
        if not code:
            code = INVALID_REQUEST
        if not message:
            message = "That submission call was not valid for the current state."
        return SubmissionError(code, message, operation_id=operation_id)

    def _replay_write(
        self,
        operation: SubmissionOperation,
        receipt: SubmissionReceipt,
        fingerprint: str,
        request_id: str,
    ) -> WriteResult:
        if receipt.fingerprint != fingerprint:
            raise _fail(
                REQUEST_ID_REUSED,
                "That request ID was already used with different input. Use a "
                "new request ID.",
            )
        if not receipt.success:
            raise self._rejection_from_receipt(receipt, operation.id)
        results: list[ChangeResult] = []
        state = operation.state
        try:
            meta = json.loads(receipt.result_metadata)
        except (TypeError, ValueError):
            meta = {}
        if isinstance(meta, Mapping):
            state = str(meta.get("state", "")) or state
            raw_results = meta.get("results", [])
            if isinstance(raw_results, list):
                for item in raw_results:
                    if isinstance(item, Mapping):
                        results.append(
                            ChangeResult(
                                type=str(item.get("type", "")),
                                path=str(item.get("path", "")),
                                upload_id=str(item.get("upload_id", "")),
                                next_offset=int(item.get("next_offset", 0) or 0),
                                complete=bool(item.get("complete", False)),
                                size=int(item.get("size", 0) or 0),
                                sha256=str(item.get("sha256", "")),
                                checked_original=bool(
                                    item.get("checked_original", False)
                                ),
                            )
                        )
        return self._budget_write_result(
            operation, receipt, results, state, True, request_id
        )

    # ------------------------------------------------------------------
    # Result budget
    # ------------------------------------------------------------------

    def _check_result_budget(self, value: Any) -> None:
        raw = _compact_json(value.as_dict())
        size = self._result_size(raw)
        if size > self._limits.tool_result_bytes:
            raise _fail(
                LIMIT_EXCEEDED,
                "That response is larger than the configured result budget; "
                "request a smaller page or range.",
            )

    @staticmethod
    def _result_size(raw: str) -> int:
        envelope = _compact_json(
            {"text": raw, "structuredContent": json.loads(raw)}
        )
        return len(envelope.encode("utf-8")) + _RESULT_ENVELOPE_OVERHEAD

    def _write_ack_preflight(
        self, operation: SubmissionOperation, revision: int, total: int, request_id: str
    ) -> None:
        base = {
            "contract_version": SUBMISSION_CONTRACT_VERSION,
            "submission_id": operation.id,
            "submission_revision": revision,
            "state": STATE_OPEN,
            "results": [],
            "items_total": total,
            "results_complete": False,
        }
        cursor = dict(base, next_cursor=_CURSOR_HANDLE_SAMPLE)
        selector = dict(
            base,
            receipt_selector={"method": _METHOD_WRITE, "request_id": request_id},
        )
        if self._result_size(_compact_json(cursor)) <= self._limits.tool_result_bytes:
            return
        if self._result_size(_compact_json(selector)) <= self._limits.tool_result_bytes:
            return
        raise _fail(
            LIMIT_EXCEEDED,
            "The configured result budget is too small to acknowledge a write; "
            "increase SOURCE_TOOL_RESULT_BYTES.",
        )

    def _budget_write_result(
        self,
        operation: SubmissionOperation,
        receipt: SubmissionReceipt,
        results: Sequence[ChangeResult],
        state: str,
        replayed: bool,
        request_id: str,
    ) -> WriteResult:
        total = len(results)
        full = WriteResult(
            operation_id=operation.id,
            revision=receipt.revision,
            state=state,
            results=list(results),
            items_total=total,
            results_complete=True,
            replayed=replayed,
        )
        if self._fits(full):
            return full
        selector = WriteResult(
            operation_id=operation.id,
            revision=receipt.revision,
            state=state,
            results=[],
            items_total=total,
            results_complete=False,
            replayed=replayed,
            receipt_selector=ReceiptSelector(_METHOD_WRITE, request_id),
        )
        if self._fits(selector):
            return selector
        raise SubmissionError(
            LIMIT_EXCEEDED,
            "Easley accepted that change but the configured result budget is "
            "too small to return its acknowledgement. Inspect the submission to "
            "read the accepted outcome.",
            operation_id=operation.id,
            outcome="accepted",
            revision=receipt.revision,
        )

    def _fits(self, result: WriteResult) -> bool:
        return (
            self._result_size(_compact_json(result.as_dict()))
            <= self._limits.tool_result_bytes
        )

    # ------------------------------------------------------------------
    # Staged reads
    # ------------------------------------------------------------------

    def read_staged(
        self,
        actor: SubmissionActor,
        operation_id: str,
        revision: int,
        path: str,
        *,
        offset: int = 0,
        max_bytes: int | None = None,
        encoding: str = "",
        stored_sha256: str = "",
    ) -> ReadStagedResult:
        self._require_actor(actor)
        operation = self._check_authority(operation_id, actor, payload=False)
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._load(operation.id)
            now = _utc(self._now())
            if operation.state == STATE_INITIALIZING:
                raise _staging_unavailable()
            if operation.state != STATE_OPEN:
                raise _fail(
                    INVALID_REQUEST,
                    "This submission is no longer open; staged source is "
                    "unavailable.",
                )
            if _submission_expired(operation, now):
                raise _fail(
                    OPERATION_EXPIRED,
                    "This submission expired; staged source is unavailable.",
                )
            if revision != operation.revision:
                raise _fail(
                    REVISION_CONFLICT,
                    "This submission changed; inspect it and read the current "
                    "revision.",
                )
            try:
                self._check_authority(operation.id, actor, payload=True)
            except SubmissionError as exc:
                if exc.code == VERSION_CONFLICT:
                    self._conflict_staged(operation)
                raise
            _validate_change_path(path)
            tree = _TreeMeta.parse(operation.tree_metadata)
            uploads = _UploadMeta.parse(operation.upload_metadata)
            staged = tree.files.get(path)
            active = path in uploads.paths
            if staged is None:
                if path in tree.declarations or active:
                    raise _fail(
                        FILE_INCOMPLETE,
                        "That file has no complete staged content yet.",
                    )
                raise _fail(
                    FILE_NOT_FOUND,
                    "That file was not found in the staging tree.",
                )
            stored = self._read_file(operation.id, staged)
            chunk = self._read_source_range(
                stored,
                staged.sha256,
                offset,
                self._limits.read_bytes if max_bytes is None else max_bytes,
                encoding,
                stored_sha256,
            )
            result = ReadStagedResult(
                operation_id=operation.id,
                revision=operation.revision,
                file=chunk,
                pending=active,
            )
            try:
                self._check_authority(operation.id, actor, payload=True)
            except SubmissionError as exc:
                if exc.code == VERSION_CONFLICT:
                    self._conflict_staged(operation)
                raise
            self._check_result_budget(result)
            return result

    def read_staged_bytes(
        self,
        actor: SubmissionActor,
        operation_id: str,
        revision: int,
        path: str,
    ) -> bytes:
        """Return one complete verified file for a caller authorized to read it."""
        self._require_actor(actor)
        operation = self._check_authority(operation_id, actor, payload=False)
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._load(operation.id)
            now = _utc(self._now())
            if operation.state != STATE_OPEN:
                raise _fail(
                    INVALID_REQUEST,
                    "This submission is no longer open; staged source is "
                    "unavailable.",
                )
            if _submission_expired(operation, now):
                raise _fail(
                    OPERATION_EXPIRED,
                    "This submission expired; staged source is unavailable.",
                )
            if revision != operation.revision:
                raise _fail(
                    REVISION_CONFLICT,
                    "This submission changed; inspect it and read the current "
                    "revision.",
                )
            self._check_authority(operation.id, actor, payload=True)
            _validate_change_path(path)
            tree = _TreeMeta.parse(operation.tree_metadata)
            staged = tree.files.get(path)
            if staged is None:
                raise _fail(
                    FILE_NOT_FOUND,
                    "That file was not found in the staging tree.",
                )
            return self._read_file(operation.id, staged)

    def read_upload_prefix(
        self,
        actor: SubmissionActor,
        operation_id: str,
        upload_id: str,
        *,
        path: str = "",
    ) -> UploadPrefix:
        """Return the acknowledged prefix hash of one active upload.

        The read holds the operation's source and staging locks, so the offset
        and hash describe one durable prefix. A later write may append bytes;
        the returned prefix remains a prefix of the upload's content.
        """
        self._require_actor(actor)
        operation = self._check_authority(operation_id, actor, payload=False)
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._load(operation.id)
            now = _utc(self._now())
            if operation.state != STATE_OPEN:
                raise _fail(
                    INVALID_REQUEST,
                    "This submission is no longer open; staged source is "
                    "unavailable.",
                )
            if _submission_expired(operation, now):
                raise _fail(
                    OPERATION_EXPIRED,
                    "This submission expired; staged source is unavailable.",
                )
            self._check_authority(operation.id, actor, payload=True)
            uploads = _UploadMeta.parse(operation.upload_metadata)
            upload = uploads.uploads.get(upload_id)
            if upload is None or (path and upload.path != path):
                raise _fail(UPLOAD_NOT_FOUND, "That upload was not found.")
            prefix = self._assemble_upload(operation.id, upload)
            self._check_authority(operation.id, actor, payload=True)
            return UploadPrefix(
                upload_id=upload.upload_id,
                path=upload.path,
                offset=len(prefix),
                sha256=_sha256_hex(prefix),
                expected_size=upload.expected_size,
            )

    def _read_source_range(
        self,
        stored: bytes,
        stored_sha256: str,
        offset: int,
        max_bytes: int,
        encoding: str,
        expected_sha256: str,
    ) -> ContentChunk:
        size = len(stored)
        if offset < 0 or offset > size:
            raise _fail(INVALID_REQUEST, "Offset must be within the file.")
        if not encoding:
            try:
                stored.decode("utf-8")
                encoding = "utf8"
            except UnicodeDecodeError:
                encoding = "base64"
        if encoding not in ("utf8", "base64"):
            raise _fail(INVALID_REQUEST, "Encoding must be utf8 or base64.")
        if encoding == "utf8":
            try:
                stored.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _fail(
                    INVALID_REQUEST,
                    "That file is not valid UTF-8; read it with base64 encoding.",
                ) from exc
        if offset > 0 and not expected_sha256:
            raise _fail(
                INVALID_REQUEST,
                "A continuation read requires stored_sha256 from the previous "
                "reply.",
            )
        if offset > 0 and expected_sha256 != stored_sha256:
            raise _fail(SOURCE_CHANGED, "The source changed; start a new read.")
        if max_bytes <= 0:
            raise _fail(INVALID_REQUEST, "max_bytes must be positive.")
        limit = min(max_bytes, self._limits.read_bytes)
        minimum = MIN_SOURCE_READ_PROGRESS if encoding == "utf8" else 1
        limit = max(limit, minimum)

        if offset == size:
            return ContentChunk(
                content="",
                encoding=encoding,
                offset=offset,
                next_offset=offset,
                eof=True,
                stored_size=size,
                stored_sha256=stored_sha256,
                effective_limit=limit,
            )
        if encoding == "utf8" and offset > 0 and (stored[offset] & 0xC0) == 0x80:
            raise _fail(
                INVALID_REQUEST,
                "Offset is inside a UTF-8 character; use a character boundary.",
            )
        end = min(offset + limit, size)
        if encoding == "utf8":
            while end > offset and end < size and (stored[end] & 0xC0) == 0x80:
                end -= 1
        window = stored[offset:end]
        content = (
            base64.b64encode(window).decode("ascii")
            if encoding == "base64"
            else window.decode("utf-8")
        )
        return ContentChunk(
            content=content,
            encoding=encoding,
            offset=offset,
            next_offset=end,
            eof=end == size,
            stored_size=size,
            stored_sha256=stored_sha256,
            effective_limit=limit,
        )

    def _conflict_staged(self, operation: SubmissionOperation) -> None:
        try:
            self.terminate(
                operation.id,
                STATE_CONFLICTED,
                expected_revision=-1,
                reason="base_changed",
                schedule_cleanup=True,
                payload_ref=operation.id,
            )
        except SubmissionError:
            pass

    # ------------------------------------------------------------------
    # Cancel and terminal transitions
    # ------------------------------------------------------------------

    def cancel(
        self, actor: SubmissionActor, request: CancelRequest
    ) -> CancelResult:
        self._require_actor(actor)
        if request.expected_revision < 0:
            raise _fail(
                INVALID_REQUEST, "A nonnegative submission_revision is required."
            )
        _validate_request_id(request.request_id)
        operation = self._check_authority(
            request.operation_id, actor, payload=False
        )
        fingerprint = _sha256_hex(
            _compact_json(
                ["cancel", request.operation_id, request.expected_revision]
            ).encode("utf-8")
        )
        request_hash = _hash_token(request.request_id)
        with self._locks.operation_locks(operation.app_id, operation.id):
            operation = self._load(operation.id)
            self._check_authority(operation.id, actor, payload=False)
            now = _utc(self._now())
            existing = self._receipt_at(
                operation.id, _METHOD_CANCEL, request_hash, now
            )
            if existing is not None:
                if existing.fingerprint != fingerprint:
                    raise _fail(
                        REQUEST_ID_REUSED,
                        "That request ID was already used with different input. "
                        "Use a new request ID.",
                    )
                if not existing.success:
                    raise self._cancel_outcome_error(
                        existing.error_code, operation.id
                    )
                return CancelResult(
                    operation_id=operation.id,
                    state=STATE_CANCELLED,
                    revision=existing.revision,
                    replayed=True,
                )
            outcome = self._cancel_tx(
                operation,
                actor,
                request,
                request_hash,
                fingerprint,
                now,
            )
            if not outcome.receipt.success:
                raise self._cancel_outcome_error(
                    outcome.receipt.error_code, operation.id
                )
            return CancelResult(
                operation_id=operation.id,
                state=STATE_CANCELLED,
                revision=outcome.receipt.revision,
                replayed=outcome.replayed,
            )

    def _cancel_tx(
        self,
        operation: SubmissionOperation,
        actor: SubmissionActor,
        request: CancelRequest,
        request_hash: str,
        fingerprint: str,
        now: datetime,
    ) -> _MutationResult:
        with self._db.write() as session:
            fresh = session.get(SubmissionOperation, operation.id)
            if fresh is None:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            self._check_authority_session(session, fresh, actor, False)
            if fresh.state in _RESOLVED_STATES and _receipts_expired(fresh, now):
                raise _fail(OPERATION_EXPIRED, "This submission expired.")
            existing = session.get(
                SubmissionReceipt, (fresh.id, _METHOD_CANCEL, request_hash)
            )
            if existing is not None:
                if existing.fingerprint != fingerprint:
                    raise _fail(
                        REQUEST_ID_REUSED,
                        "That request ID was already used with different input. "
                        "Use a new request ID.",
                    )
                if not self._receipt_retention_valid(fresh, existing, now):
                    raise _fail(OPERATION_EXPIRED, "This submission expired.")
                return _MutationResult(existing, fresh, True)

            refusal = self._cancel_refusal(fresh, request.expected_revision)
            if refusal is not None:
                code, message = refusal
                if (
                    self._limits.max_mutations > 0
                    and fresh.receipt_count >= self._limits.max_mutations
                ):
                    raise _fail(
                        LIMIT_EXCEEDED,
                        "That call exceeds a configured limit. Divide it into "
                        "smaller calls.",
                    )
                receipt = SubmissionReceipt(
                    operation_id=fresh.id,
                    method=_METHOD_CANCEL,
                    request_hash=request_hash,
                    fingerprint=fingerprint,
                    success=0,
                    error_code=code,
                    revision=fresh.revision,
                    result_metadata=_compact_json(
                        {"code": code, "message": message}
                    ),
                    created_at=_format_time(now),
                    expires_at=_format_time(now + _operation_receipt_ttl(fresh)),
                )
                fresh.receipt_count += 1
                fresh.updated_at = _format_time(now)
                session.add(receipt)
                return _MutationResult(receipt, fresh, False)
            if (
                self._limits.max_mutations > 0
                and fresh.receipt_count >= self._limits.max_mutations
            ):
                raise _fail(
                    LIMIT_EXCEEDED,
                    "That call exceeds a configured limit. Divide it into "
                    "smaller calls.",
                )
            new_revision = fresh.revision + 1
            deadline = now + _operation_receipt_ttl(fresh)
            receipt = SubmissionReceipt(
                operation_id=fresh.id,
                method=_METHOD_CANCEL,
                request_hash=request_hash,
                fingerprint=fingerprint,
                success=1,
                error_code="",
                revision=new_revision,
                result_metadata=_compact_json({"code": "cancelled"}),
                created_at=_format_time(now),
                expires_at=_format_time(deadline),
            )
            fresh.state = STATE_CANCELLED
            fresh.revision = new_revision
            fresh.reserved_bytes = 0
            fresh.reserved_objects = 0
            fresh.payload_cleanup = _CLEANUP_PENDING
            fresh.cleanup_reason = "cancelled"
            fresh.cleanup_due_at = _format_time(now)
            fresh.terminal_at = _format_time(now)
            fresh.receipt_count += 1
            fresh.updated_at = _format_time(now)
            for item in session.scalars(
                select(SubmissionReceipt).where(
                    SubmissionReceipt.operation_id == fresh.id
                )
            ):
                item.expires_at = _format_time(deadline)
            session.add(receipt)
            session.add(
                SubmissionCleanupTask(
                    operation_id=fresh.id,
                    app_id=fresh.app_id,
                    payload_ref=fresh.id,
                    state=_CLEANUP_PENDING,
                    reason="cancelled",
                    attempts=0,
                    reclaim_bytes=fresh.occupied_bytes,
                    reclaim_objects=fresh.occupied_objects,
                    next_due_at=_format_time(now),
                    created_at=_format_time(now),
                    updated_at=_format_time(now),
                    finished_at=None,
                )
            )
            return _MutationResult(receipt, fresh, False)

    @staticmethod
    def _cancel_refusal(
        operation: SubmissionOperation, expected_revision: int
    ) -> tuple[str, str] | None:
        if operation.state == STATE_CANCELLED:
            return (
                _OUTCOME_ALREADY_CANCELLED,
                "That submission was already cancelled.",
            )
        if operation.state == STATE_FINALIZING:
            return (
                _OUTCOME_FINALIZING,
                "Easley is checking this publication. Poll its result rather "
                "than cancelling.",
            )
        if operation.state == STATE_PUBLISHED:
            return (
                _OUTCOME_PUBLISHED,
                "That submission was already published.",
            )
        if operation.state in _ACTIVE_STATES:
            if expected_revision != operation.revision:
                return (
                    _OUTCOME_REVISION_CONFLICT,
                    "This submission changed; inspect it and retry cancellation "
                    "with the current revision.",
                )
            return None
        return (
            _OUTCOME_INVALID_STATE,
            "This submission cannot be cancelled in its current state.",
        )

    def _cancel_outcome_error(self, code: str, operation_id: str) -> SubmissionError:
        messages = {
            _OUTCOME_ALREADY_CANCELLED: "That submission was already cancelled.",
            _OUTCOME_FINALIZING: (
                "Easley is checking this publication. Poll its result rather "
                "than cancelling."
            ),
            _OUTCOME_PUBLISHED: "That submission was already published.",
            _OUTCOME_REVISION_CONFLICT: (
                "This submission changed; inspect it and retry cancellation "
                "with the current revision."
            ),
        }
        protocol = {
            _OUTCOME_ALREADY_CANCELLED: ALREADY_CANCELLED,
            _OUTCOME_FINALIZING: PUBLICATION_PENDING,
            _OUTCOME_PUBLISHED: ALREADY_PUBLISHED,
            _OUTCOME_REVISION_CONFLICT: REVISION_CONFLICT,
        }.get(code, INVALID_REQUEST)
        return SubmissionError(
            protocol,
            messages.get(
                code,
                "This submission cannot be cancelled in its current state.",
            ),
            operation_id=operation_id,
        )

    def terminate(
        self,
        operation_id: str,
        target: str,
        *,
        actor: SubmissionActor | None = None,
        workspace_id: int = 0,
        expected_revision: int = -1,
        reason: str = "",
        schedule_cleanup: bool = True,
        payload_ref: str = "",
    ) -> SubmissionOperation:
        """Move one operation to a terminal or sealed state.

        Publication callers use this to mark ``finalizing``, ``published`` or a
        failure outcome. A resolved target releases reserved headroom and, when
        ``schedule_cleanup`` is set, records a durable cleanup obligation.
        """
        if target not in _STATES:
            raise _fail(INVALID_REQUEST, "Invalid submission state.")
        now = _utc(self._now())
        with self._db.write() as session:
            operation = session.get(SubmissionOperation, operation_id)
            if operation is None:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            if actor is not None:
                self._check_authority_session(session, operation, actor, False)
            elif workspace_id and operation.workspace_id != workspace_id:
                raise _fail(OPERATION_NOT_FOUND, "That submission was not found.")
            if operation.state == target:
                return operation
            if expected_revision >= 0 and expected_revision != operation.revision:
                raise _fail(
                    REVISION_CONFLICT,
                    "This submission changed; inspect it and retry with the "
                    "current revision.",
                )
            if not _valid_transition(operation.state, target):
                raise _fail(
                    INVALID_REQUEST,
                    "That submission call was not valid for the current state.",
                )
            resolved = target in _RESOLVED_STATES
            cleanup = operation.payload_cleanup
            schedule = False
            if target == STATE_RECOVERY_REQUIRED:
                cleanup = _CLEANUP_PINNED
            elif target == STATE_FINALIZING:
                pass
            elif resolved:
                if schedule_cleanup:
                    cleanup = _CLEANUP_PENDING
                    schedule = True
                else:
                    cleanup = _CLEANUP_COMPLETE
            terminal_at = _format_time(now) if resolved else None
            reserved_bytes = operation.reserved_bytes
            reserved_objects = operation.reserved_objects
            occupied_bytes = operation.occupied_bytes
            occupied_objects = operation.occupied_objects
            if resolved:
                reserved_bytes = 0
                reserved_objects = 0
                if not schedule:
                    occupied_bytes = 0
                    occupied_objects = 0
            operation.state = target
            operation.reserved_bytes = reserved_bytes
            operation.reserved_objects = reserved_objects
            operation.occupied_bytes = occupied_bytes
            operation.occupied_objects = occupied_objects
            operation.payload_cleanup = cleanup
            operation.cleanup_reason = reason
            operation.cleanup_due_at = _format_time(now) if schedule else None
            operation.terminal_at = terminal_at
            operation.updated_at = _format_time(now)
            if resolved:
                deadline = now + _operation_receipt_ttl(operation)
                for item in session.scalars(
                    select(SubmissionReceipt).where(
                        SubmissionReceipt.operation_id == operation.id
                    )
                ):
                    item.expires_at = _format_time(deadline)
            if schedule:
                session.add(
                    SubmissionCleanupTask(
                        operation_id=operation.id,
                        app_id=operation.app_id,
                        payload_ref=payload_ref,
                        state=_CLEANUP_PENDING,
                        reason=reason,
                        attempts=0,
                        reclaim_bytes=operation.occupied_bytes,
                        reclaim_objects=operation.occupied_objects,
                        next_due_at=_format_time(now),
                        created_at=_format_time(now),
                        updated_at=_format_time(now),
                        finished_at=None,
                    )
                )
        return self._load(operation_id)

    # ------------------------------------------------------------------
    # Receipt and identity reads
    # ------------------------------------------------------------------

    def read_receipt(
        self,
        actor: SubmissionActor,
        operation_id: str,
        method: str,
        request_id: str,
    ) -> ReceiptView:
        self._require_actor(actor)
        if method not in _METHODS:
            raise _fail(INVALID_REQUEST, "Invalid submission method.")
        _validate_request_id(request_id)
        operation = self._check_authority(operation_id, actor, payload=False)
        request_hash = _hash_token(request_id)
        now = _utc(self._now())
        receipt = self._receipt_at(operation.id, method, request_hash, now)
        if receipt is None:
            raise _fail(OPERATION_NOT_FOUND, "That request was not found.")
        results: list[ChangeResult] = []
        state = operation.state
        try:
            meta = json.loads(receipt.result_metadata)
        except (TypeError, ValueError):
            meta = {}
        if isinstance(meta, Mapping):
            state = str(meta.get("state", "")) or state
            raw_results = meta.get("results", [])
            if isinstance(raw_results, list):
                for item in raw_results:
                    if isinstance(item, Mapping):
                        results.append(
                            ChangeResult(
                                type=str(item.get("type", "")),
                                path=str(item.get("path", "")),
                                upload_id=str(item.get("upload_id", "")),
                                next_offset=int(item.get("next_offset", 0) or 0),
                                complete=bool(item.get("complete", False)),
                                size=int(item.get("size", 0) or 0),
                                sha256=str(item.get("sha256", "")),
                                checked_original=bool(
                                    item.get("checked_original", False)
                                ),
                            )
                        )
        created = _parse_time(receipt.created_at)
        expires = _parse_time(receipt.expires_at)
        if created is None or expires is None:
            raise _internal()
        return ReceiptView(
            method=receipt.method,
            request_id=request_id,
            fingerprint=receipt.fingerprint,
            success=bool(receipt.success),
            error_code=receipt.error_code,
            revision=receipt.revision,
            results=results,
            state=state,
            created_at=created,
            expires_at=expires,
        )

    def find_by_request(
        self,
        actor: SubmissionActor,
        kind: str,
        request_id: str,
    ) -> SubmissionOperation:
        self._require_actor(actor)
        if kind not in _KINDS:
            raise _fail(INVALID_REQUEST, "kind must be begin, inline or starter.")
        _validate_request_id(request_id)
        request_hash = _hash_token(request_id)
        with self._db.read() as session:
            operation = self._load_by_request(
                session, actor.workspace_id, actor.user_id, kind, request_hash
            )
            if operation is None:
                raise _fail(OPERATION_NOT_FOUND, "That request was not found.")
            self._check_authority_session(session, operation, actor, False)
            return operation

    # ------------------------------------------------------------------
    # Cleanup ownership
    # ------------------------------------------------------------------

    def run_cleanup(self, *, limit: int = 200) -> CleanupReport:
        """Process due private-payload cleanup obligations once.

        The payload directory is unlinked under the source and operation locks
        before the task is marked complete. A failed or locked unlink keeps the
        capacity charge and records a bounded retry.
        """
        limit = max(0, min(limit, 1000))
        if limit == 0:
            return CleanupReport()
        now = _utc(self._now())
        with self._db.read() as session:
            tasks = list(
                session.scalars(
                    select(SubmissionCleanupTask)
                    .where(
                        SubmissionCleanupTask.state != _CLEANUP_COMPLETE,
                        (SubmissionCleanupTask.next_due_at.is_(None))
                        | (SubmissionCleanupTask.next_due_at <= _format_time(now)),
                    )
                    .order_by(
                        func.coalesce(
                            SubmissionCleanupTask.next_due_at,
                            SubmissionCleanupTask.created_at,
                        ),
                        SubmissionCleanupTask.id,
                    )
                    .limit(limit)
                )
            )
        report = CleanupReport()
        attempt_window = self._limits.reconcile_attempt
        for task in tasks:
            updated = _parse_time(task.updated_at)
            if (
                task.state == _CLEANUP_PINNED
                and updated is not None
                and now - updated < attempt_window
            ):
                report.skipped += 1
                continue
            locks = self._locks.try_operation_locks(
                task.app_id, task.operation_id
            )
            if locks is None:
                self._reschedule_cleanup(
                    task.id,
                    _CLEANUP_BLOCKED,
                    "locked",
                    now + self._cleanup_backoff(task.attempts),
                    now,
                )
                report.blocked += 1
                continue
            with locks:
                ref = task.payload_ref or task.operation_id
                try:
                    self._files.remove_operation(ref)
                except SubmissionFileError:
                    self._reschedule_cleanup(
                        task.id,
                        _CLEANUP_BLOCKED,
                        "unlink_failed",
                        now + self._cleanup_backoff(task.attempts),
                        now,
                    )
                    report.blocked += 1
                    continue
                self._complete_cleanup(task.id, now)
                report.completed += 1
        return report

    def maintain_staging(self, *, limit: int = 200) -> None:
        """Expire due submissions and recover abandoned empty begin operations."""
        now = _utc(self._now())
        with self._db.read() as session:
            operations = list(session.scalars(
                select(SubmissionOperation)
                .where(SubmissionOperation.state.in_(_ACTIVE_STATES))
                .order_by(SubmissionOperation.idle_expires_at, SubmissionOperation.id)
                .limit(limit)
            ))
        for candidate in operations:
            scope = self._locks.try_operation_locks(candidate.app_id, candidate.id)
            if scope is None:
                continue
            with scope:
                operation = self._load(candidate.id)
                if operation.state not in _ACTIVE_STATES:
                    continue
                if _submission_expired(operation, now):
                    self.terminate(
                        operation.id, STATE_EXPIRED, reason="expired",
                        schedule_cleanup=True, payload_ref=operation.id,
                    )
                elif (
                    operation.state == STATE_INITIALIZING
                    and operation.mode == MODE_FULL
                    and operation.kind == KIND_BEGIN
                ):
                    try:
                        self._finish_initialization(operation, None, "")
                    except SubmissionError as exc:
                        self._classify_initialization_failure(operation, exc)

    def _reschedule_cleanup(
        self,
        task_id: int,
        state: str,
        reason: str,
        next_due: datetime,
        now: datetime,
    ) -> None:
        with self._db.write() as session:
            task = session.get(SubmissionCleanupTask, task_id)
            if task is None or task.state == _CLEANUP_COMPLETE:
                return
            task.state = state
            task.reason = reason
            task.attempts += 1
            task.next_due_at = _format_time(next_due)
            task.updated_at = _format_time(now)

    def _complete_cleanup(self, task_id: int, now: datetime) -> None:
        with self._db.write() as session:
            task = session.get(SubmissionCleanupTask, task_id)
            if task is None or task.state == _CLEANUP_COMPLETE:
                return
            task.state = _CLEANUP_COMPLETE
            task.finished_at = _format_time(now)
            task.updated_at = _format_time(now)
            session.flush()
            if task.operation_id:
                remaining = session.scalar(
                    select(func.count())
                    .select_from(SubmissionCleanupTask)
                    .where(
                        SubmissionCleanupTask.operation_id == task.operation_id,
                        SubmissionCleanupTask.state != _CLEANUP_COMPLETE,
                    )
                ) or 0
                if remaining == 0:
                    operation = session.get(
                        SubmissionOperation, task.operation_id
                    )
                    if operation is not None:
                        operation.occupied_bytes = 0
                        operation.occupied_objects = 0
                        operation.payload_cleanup = _CLEANUP_COMPLETE
                        operation.cleanup_due_at = None
                        operation.updated_at = _format_time(now)

    def _cleanup_backoff(self, attempts: int) -> timedelta:
        maximum = self._limits.reconcile_max_backoff
        delay = timedelta(seconds=1)
        for _ in range(min(attempts, 16)):
            if delay >= maximum:
                break
            delay *= 2
        return min(delay, maximum)


@dataclass(frozen=True, slots=True)
class _Expected:
    size: int | None
    sha256: str
