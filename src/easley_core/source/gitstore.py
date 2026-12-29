"""Native Git source history with canonical commits and controlled execution."""

from __future__ import annotations

import calendar
import hashlib
import json
import os
import posixpath
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import BinaryIO

from ..json_encoding import encode_json

ACCEPTED_REF = "refs/heads/main"
CANDIDATE_PREFIX = "refs/easley/candidates/"
ZERO_OID = "0" * 40

MIN_GIT_MAJOR = 2
MIN_GIT_MINOR = 43

DEFAULT_READ_TIMEOUT = 30.0
DEFAULT_WRITE_TIMEOUT = 120.0
DEFAULT_EXPORT_TIMEOUT = 1800.0

MAX_FILES = 10000
MAX_FILE_BYTES = 16 << 20
MAX_TOTAL_BYTES = 64 << 20
MAX_PATH_BYTES = 4096
MAX_PATH_SEGMENT_BYTES = 255
MAX_SUMMARY_BYTES = 512
MAX_SUBMISSION_ID_BYTES = 128
MAX_COMMIT_BYTES = 1 << 20
MAX_TREE_BYTES = 32 << 20
MAX_STDERR_BYTES = 32 << 10
MAX_OUTPUT_BYTES = 64 << 20

METADATA_FORMAT = "easley-source-v1"
REPOSITORY_FORMAT = "1"
AUTHOR_NAME = "Easley User"

_APP_ID = re.compile(r"^app_[0-9a-f]{32}$")
_OID = re.compile(r"^[0-9a-f]{40}$")
_VERSION = re.compile(r"(?m)^git version (\d+)\.(\d+)")
_TIMESTAMP = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)
_SEPARATOR_LOOKALIKES = frozenset(
    {"\ufffd", "\u2044", "\u2215", "\u29f8", "\uff0f", "\uff3c"}
)


class GitStoreError(Exception):
    """Base class for source-history failures."""


class InvalidInput(GitStoreError, ValueError):
    """Caller input or a source path is invalid."""


class NotInitialized(GitStoreError):
    """The app repository is missing."""


class UnrelatedRepository(GitStoreError):
    """An existing repository is not managed for this app."""


class NotFound(GitStoreError):
    """A commit or accepted history is missing."""


class Conflict(GitStoreError):
    """Accepted history changed or linear-history rules do not hold."""


class Corrupt(GitStoreError):
    """History data is missing, malformed or unreadable."""


class DestinationExists(GitStoreError):
    """An export destination already exists."""


class OutputLimit(GitStoreError):
    """A Git command response exceeded its bound."""


class CommandFailed(GitStoreError):
    """A Git command exited non-zero."""

    def __init__(self, op: str, returncode: int, detail: str = "") -> None:
        self.op = op
        self.returncode = returncode
        self.detail = detail
        message = f"gitstore: {op} failed: exit status {returncode}"
        if detail:
            message += f" ({detail})"
        super().__init__(message)


class GitCancelled(GitStoreError):
    """A Git command was cancelled by its caller."""


class GitTimeout(GitCancelled):
    """A Git command exceeded its deadline."""


@dataclass(frozen=True, slots=True)
class GitTime:
    """A UTC instant with nanosecond precision."""

    seconds: int
    nanoseconds: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.nanoseconds < 1_000_000_000:
            raise ValueError("nanoseconds must be between 0 and 999999999")

    @classmethod
    def from_datetime(cls, value: datetime) -> "GitTime":
        """Convert an aware datetime, rejecting naive or out-of-range values."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("created_at must be timezone-aware")
        utc = value.astimezone(UTC)
        seconds = calendar.timegm(utc.utctimetuple())
        return cls(seconds=seconds, nanoseconds=utc.microsecond * 1000)

    @classmethod
    def parse(cls, value: str) -> "GitTime":
        """Parse a stored RFC 3339 timestamp with up to nine fractional digits."""
        match = _TIMESTAMP.fullmatch(value)
        if match is None:
            raise ValueError(f"invalid timestamp {value!r}")
        year, month, day, hour, minute, second = (
            int(match.group(index)) for index in range(1, 7)
        )
        if hour > 23 or minute > 59 or second > 59:
            raise ValueError(f"invalid timestamp {value!r}")
        try:
            moment = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
            seconds = calendar.timegm(moment.utctimetuple())
        except (OverflowError, ValueError) as exc:
            raise ValueError(f"invalid timestamp {value!r}") from exc
        fraction = (match.group(7) or "").ljust(9, "0")
        offset = match.group(8)
        if offset != "Z":
            offset_hour = int(offset[1:3])
            offset_minute = int(offset[4:6])
            if offset_hour > 23 or offset_minute > 59:
                raise ValueError(f"invalid timestamp {value!r}")
            delta = (offset_hour * 60 + offset_minute) * 60
            seconds -= delta if offset[0] == "+" else -delta
        return cls(seconds=seconds, nanoseconds=int(fraction))

    def to_datetime(self) -> datetime:
        """Return the instant truncated to Python's microsecond resolution."""
        return datetime.fromtimestamp(self.seconds, UTC).replace(
            microsecond=self.nanoseconds // 1000
        )

    def rfc3339(self) -> str:
        """Encode the instant as UTC RFC 3339 with trimmed fractional seconds."""
        moment = datetime.fromtimestamp(self.seconds, UTC)
        prefix = moment.strftime("%Y-%m-%dT%H:%M:%S")
        if self.nanoseconds:
            return f"{prefix}.{self.nanoseconds:09d}".rstrip("0") + "Z"
        return prefix + "Z"

    def unix(self) -> int:
        """Return Unix seconds."""
        return self.seconds

    @property
    def year(self) -> int:
        return datetime.fromtimestamp(self.seconds, UTC).year

    def __str__(self) -> str:
        return self.rfc3339()


@dataclass(frozen=True, slots=True)
class Metadata:
    """Server-owned revision metadata encoded in the commit message."""

    version: int
    author_id: int
    created_at: GitTime | datetime
    digest: str
    summary: str = ""
    submission_id: str = ""
    restored_from_version: int = 0


@dataclass(frozen=True, slots=True)
class Commit:
    """One parsed source revision; ``parent`` is empty for the first revision."""

    id: str
    parent: str
    metadata: Metadata


@dataclass(frozen=True, slots=True)
class GitFile:
    """One source file with exact bytes and a slash-separated path."""

    path: str
    content: bytes


@dataclass(frozen=True, slots=True)
class _TreeEntry:
    path: str
    oid: str


class CancelToken:
    """A caller-controlled cancellation signal with an optional deadline."""

    def __init__(self, timeout: float | None = None) -> None:
        self._event = threading.Event()
        self.deadline = (
            time.monotonic() + timeout if timeout is not None else None
        )

    def set(self) -> None:
        self._event.set()

    def cancel(self) -> None:
        self._event.set()

    def is_set(self) -> bool:
        return self._event.is_set()


@dataclass(frozen=True, slots=True)
class _Workspace:
    home: str
    tmp: str
    hooks: str
    template: str


class _BoundedBuffer:
    def __init__(self, limit: int) -> None:
        self._data = bytearray()
        self._limit = limit
        self.truncated = False

    def write(self, data: bytes) -> None:
        room = self._limit - len(self._data)
        if room > 0:
            self._data.extend(data[:room])
        if room < len(data):
            self.truncated = True

    def bytes(self) -> bytes:
        return bytes(self._data)


def valid_app_id(value: str) -> bool:
    """Report whether ``value`` is an immutable Easley app ID."""
    return _APP_ID.fullmatch(value) is not None


def _timeout(value: float | None, default: float) -> float:
    return default if value is None else value


def valid_oid(value: str) -> bool:
    """Report whether ``value`` is a lower-case SHA-1 object ID."""
    return _OID.fullmatch(value) is not None


def author_email(author_id: int) -> str:
    """Return the synthetic commit email for an author ID."""
    return f"user-{author_id}@users.easley.invalid"


def validate_path(value: str) -> None:
    """Reject an unsafe source-tree path using the history grammar.

    Native history permits spaces and graphic Unicode. Hosting submission
    validation applies a stricter grammar before a tree reaches Git.
    """
    if value == "":
        raise InvalidInput("gitstore: invalid input: empty file path")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InvalidInput("gitstore: invalid input: invalid file path") from exc
    if len(encoded) > MAX_PATH_BYTES or "\\" in value:
        raise InvalidInput(f"gitstore: invalid input: invalid file path {value!r}")
    for segment in value.split("/"):
        if segment in ("", ".", "..") or segment.casefold() == ".git":
            raise InvalidInput(
                f"gitstore: invalid input: invalid file path {value!r}"
            )
        if len(segment.encode("utf-8")) > MAX_PATH_SEGMENT_BYTES:
            raise InvalidInput("gitstore: invalid input: file path segment is too long")
        for char in segment:
            if char in _SEPARATOR_LOOKALIKES or unicodedata.category(char) == "Cc":
                raise InvalidInput(
                    f"gitstore: invalid input: invalid file path {value!r}"
                )


def normalize_files(files: list[GitFile] | tuple[GitFile, ...]) -> tuple[GitFile, ...]:
    """Validate and sort an exact source inventory."""
    if len(files) > MAX_FILES:
        raise InvalidInput("gitstore: invalid input: too many files")
    out: list[GitFile] = []
    seen: set[str] = set()
    total = 0
    for item in files:
        validate_path(item.path)
        if len(item.content) > MAX_FILE_BYTES:
            raise InvalidInput(
                f"gitstore: invalid input: file {item.path!r} is too large"
            )
        total += len(item.content)
        if total > MAX_TOTAL_BYTES:
            raise InvalidInput("gitstore: invalid input: source is too large")
        if item.path in seen:
            raise InvalidInput(
                f"gitstore: invalid input: duplicate file path {item.path!r}"
            )
        seen.add(item.path)
        out.append(GitFile(path=item.path, content=item.content))
    out.sort(key=lambda item: item.path)
    _check_file_conflicts(out)
    return tuple(out)


def _check_file_conflicts(files: list[GitFile] | tuple[GitFile, ...]) -> None:
    seen = {item.path for item in files}
    for item in files:
        segments = item.path.split("/")
        for index in range(1, len(segments)):
            parent = "/".join(segments[:index])
            if parent in seen:
                raise InvalidInput(
                    "gitstore: invalid input: file and directory path conflict "
                    f"{parent!r}"
                )


def normalize_metadata(metadata: Metadata) -> Metadata:
    """Validate revision metadata and convert ``created_at`` to ``GitTime``."""
    if isinstance(metadata.created_at, GitTime):
        created_at = metadata.created_at
    elif isinstance(metadata.created_at, datetime):
        try:
            created_at = GitTime.from_datetime(metadata.created_at)
        except (ValueError, OverflowError) as exc:
            raise InvalidInput(
                "gitstore: invalid input: invalid created_at"
            ) from exc
    else:
        raise InvalidInput("gitstore: invalid input: invalid created_at")
    if metadata.version <= 0:
        raise InvalidInput("gitstore: invalid input: version must be positive")
    if metadata.author_id <= 0:
        raise InvalidInput("gitstore: invalid input: author id must be positive")
    try:
        year = created_at.year
    except (OverflowError, OSError, ValueError) as exc:
        raise InvalidInput("gitstore: invalid input: invalid created_at") from exc
    if created_at.seconds < 0 or year > 9999:
        raise InvalidInput("gitstore: invalid input: invalid created_at")
    if not _valid_digest(metadata.digest):
        raise InvalidInput("gitstore: invalid input: invalid digest")
    if not _valid_text(metadata.summary, MAX_SUMMARY_BYTES, allow_spaces=True):
        raise InvalidInput("gitstore: invalid input: invalid summary")
    if not _valid_text(
        metadata.submission_id, MAX_SUBMISSION_ID_BYTES, allow_spaces=False
    ):
        raise InvalidInput("gitstore: invalid input: invalid submission id")
    if metadata.restored_from_version < 0 or (
        metadata.restored_from_version > 0
        and metadata.restored_from_version >= metadata.version
    ):
        raise InvalidInput(
            "gitstore: invalid input: invalid restored_from_version"
        )
    return Metadata(
        version=metadata.version,
        author_id=metadata.author_id,
        created_at=created_at,
        digest=metadata.digest,
        summary=metadata.summary,
        submission_id=metadata.submission_id,
        restored_from_version=metadata.restored_from_version,
    )


def _valid_digest(value: str) -> bool:
    if len(value) != 64 or value.lower() != value:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _valid_text(value: str, limit: int, *, allow_spaces: bool) -> bool:
    try:
        raw = value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    if len(raw) > limit:
        return False
    for char in value:
        if unicodedata.category(char) == "Cc":
            return False
        if not allow_spaces and char.isspace():
            return False
    return True


def encode_metadata(metadata: Metadata) -> bytes:
    """Encode the canonical commit-message payload as ordered JSON."""
    created_at = (
        metadata.created_at
        if isinstance(metadata.created_at, GitTime)
        else GitTime.from_datetime(metadata.created_at)
    )
    payload = {
        "format": METADATA_FORMAT,
        "metadata": {
            "version": metadata.version,
            "author_id": metadata.author_id,
            "created_at": created_at.rfc3339(),
            "digest": metadata.digest,
            "summary": metadata.summary,
            "submission_id": metadata.submission_id,
            "restored_from_version": metadata.restored_from_version,
        },
    }
    try:
        return encode_json(payload).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InvalidInput("gitstore: invalid input: invalid unicode text") from exc


def _reject_constant(value: str) -> None:
    raise ValueError(value)


def _reject_float(value: str) -> None:
    raise ValueError(value)


def decode_metadata(raw: bytes) -> Metadata:
    """Decode canonical commit metadata, rejecting unknown or noncanonical bytes."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Corrupt("gitstore: history is missing or corrupt") from exc
    try:
        value = json.loads(
            text,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        raise Corrupt("gitstore: history is missing or corrupt") from exc
    if not isinstance(value, dict) or set(value) != {"format", "metadata"}:
        raise Corrupt("gitstore: history is missing or corrupt")
    if value.get("format") != METADATA_FORMAT:
        raise Corrupt("gitstore: unsupported commit metadata format")
    metadata_value = value.get("metadata")
    if not isinstance(metadata_value, dict):
        raise Corrupt("gitstore: history is missing or corrupt")
    allowed = {
        "version",
        "author_id",
        "created_at",
        "digest",
        "summary",
        "submission_id",
        "restored_from_version",
    }
    if set(metadata_value) - allowed:
        raise Corrupt("gitstore: history is missing or corrupt")
    try:
        version = _json_int(metadata_value.get("version"))
        author_id = _json_int(metadata_value.get("author_id"))
        created_text = metadata_value.get("created_at")
        digest = metadata_value.get("digest")
        summary = metadata_value.get("summary", "")
        submission_id = metadata_value.get("submission_id", "")
        restored = _json_int(metadata_value.get("restored_from_version", 0))
        if not isinstance(created_text, str) or not isinstance(digest, str):
            raise ValueError
        if not isinstance(summary, str) or not isinstance(submission_id, str):
            raise ValueError
        created_at = GitTime.parse(created_text)
    except (ValueError, TypeError) as exc:
        raise Corrupt("gitstore: history is missing or corrupt") from exc
    try:
        metadata = normalize_metadata(
            Metadata(
                version=version,
                author_id=author_id,
                created_at=created_at,
                digest=digest,
                summary=summary,
                submission_id=submission_id,
                restored_from_version=restored,
            )
        )
    except InvalidInput as exc:
        raise Corrupt("gitstore: history is missing or corrupt") from exc
    if encode_metadata(metadata) != raw:
        raise Corrupt("gitstore: commit metadata is not canonical")
    return metadata


def _json_int(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError
    return value


def _build_import_stream(
    ref: str,
    parent: str,
    files: tuple[GitFile, ...],
    metadata: Metadata,
    message: bytes,
) -> bytes:
    out = bytearray()
    out.extend(b"feature done\ncommit ")
    out.extend(ref.encode("ascii"))
    out.extend(b"\n")
    person = (
        f"{AUTHOR_NAME} <{author_email(metadata.author_id)}> "
        f"{metadata.created_at.unix()} +0000"  # type: ignore[union-attr]
    )
    out.extend(b"author ")
    out.extend(person.encode("utf-8"))
    out.extend(b"\ncommitter ")
    out.extend(person.encode("utf-8"))
    out.extend(b"\n")
    _write_import_data(out, message)
    if parent:
        out.extend(b"from ")
        out.extend(parent.encode("ascii"))
        out.extend(b"\n")
    out.extend(b"deleteall\n")
    for item in files:
        out.extend(b"M 100644 inline ")
        out.extend(_quote_import_path(item.path))
        out.extend(b"\n")
        _write_import_data(out, item.content)
    out.extend(b"done\n")
    return bytes(out)


def _write_import_data(out: bytearray, data: bytes) -> None:
    out.extend(b"data ")
    out.extend(str(len(data)).encode("ascii"))
    out.extend(b"\n")
    out.extend(data)
    out.extend(b"\n")


def _quote_import_path(value: str) -> bytes:
    out = bytearray(b'"')
    for byte in value.encode("utf-8"):
        if byte in (0x22, 0x5C):
            out.append(0x5C)
            out.append(byte)
        elif 0x20 <= byte < 0x7F:
            out.append(byte)
        else:
            out.append(0x5C)
            out.append(0x30 + ((byte >> 6) & 7))
            out.append(0x30 + ((byte >> 3) & 7))
            out.append(0x30 + (byte & 7))
    out.append(0x22)
    return bytes(out)


class Store:
    """Manages native Git history under one source root.

    Callers must hold the app's cross-process source lock while calling
    :meth:`ensure`, :meth:`create` or :meth:`accept`.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        raw_root = os.fspath(root)
        if not raw_root.strip():
            raise InvalidInput("gitstore: invalid input: source root is empty")
        absolute = os.path.abspath(raw_root)
        if not os.path.exists(absolute):
            raise InvalidInput("gitstore: invalid input: source root does not exist")
        if not os.path.isdir(absolute):
            raise InvalidInput(
                "gitstore: invalid input: source root is not a directory"
            )
        self.root = os.path.realpath(absolute)
        self.git_path = self._look_path_git()
        self.workspace = _new_workspace(self.root)
        self._check_git()

    @staticmethod
    def _look_path_git() -> str:
        found = shutil.which("git")
        if not found:
            raise InvalidInput("gitstore: git executable not found")
        return os.path.abspath(found)

    def _app_paths(self, app_id: str) -> tuple[str, str]:
        if not valid_app_id(app_id):
            raise InvalidInput("gitstore: invalid input: invalid app id")
        app_dir = os.path.join(self.root, app_id)
        return app_dir, os.path.join(app_dir, "history.git")

    def _read_repo(self, app_id: str) -> str:
        app_dir, repo = self._app_paths(app_id)
        try:
            _check_directory(app_dir)
        except FileNotFoundError as exc:
            raise NotInitialized(
                f"gitstore: repository is not initialized: {app_id}"
            ) from exc
        self._validate_repo(repo, app_id)
        return repo

    def ensure(
        self,
        app_id: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> None:
        """Create the app repository when missing and validate an existing one."""
        app_dir, repo = self._app_paths(app_id)
        created_app = False
        try:
            os.lstat(app_dir)
        except FileNotFoundError:
            try:
                os.mkdir(app_dir, 0o700)
            except FileExistsError:
                os.lstat(app_dir)
                if os.path.islink(app_dir) or not os.path.isdir(app_dir):
                    raise UnrelatedRepository(
                        "gitstore: existing repository is not managed for this app"
                    )
            else:
                created_app = True
        else:
            if os.path.islink(app_dir) or not os.path.isdir(app_dir):
                raise UnrelatedRepository(
                    "gitstore: existing repository is not managed for this app"
                )

        try:
            os.lstat(repo)
        except FileNotFoundError:
            pass
        else:
            if os.path.islink(repo) or not os.path.isdir(repo):
                raise UnrelatedRepository(
                    "gitstore: existing repository is not managed for this app"
                )
            self._validate_repo(repo, app_id, timeout=timeout, cancel=cancel)
            os.chmod(repo, 0o700)
            return

        try:
            self._create_repo(app_id, repo, timeout=timeout, cancel=cancel)
        except BaseException:
            if created_app:
                try:
                    os.rmdir(app_dir)
                except OSError:
                    pass
            raise

    def _create_repo(
        self,
        app_id: str,
        repo: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> None:
        try:
            os.mkdir(repo, 0o700)
        except FileExistsError as exc:
            raise UnrelatedRepository(
                "gitstore: existing repository is not managed for this app"
            ) from exc
        ok = False
        try:
            self._run(
                "init",
                [
                    "init",
                    "--bare",
                    "--quiet",
                    "--initial-branch=main",
                    "--object-format=sha1",
                    f"--template={self.workspace.template}",
                    repo,
                ],
                timeout=_timeout(timeout, DEFAULT_WRITE_TIMEOUT),
                cancel=cancel,
            )
            self._remove_hooks(repo)
            for key, value in (
                ("core.logAllRefUpdates", "false"),
                ("core.fsync", "all"),
                ("core.fsyncMethod", "fsync"),
                ("gc.auto", "0"),
                ("gc.autoDetach", "false"),
                ("maintenance.auto", "false"),
                ("easley.repositoryformat", REPOSITORY_FORMAT),
            ):
                self._set_config(repo, key, value, timeout=timeout, cancel=cancel)
            self._set_config(
                repo, "easley.appid", app_id, timeout=timeout, cancel=cancel
            )
            _chmod_repo(repo)
            self._validate_repo(repo, app_id, timeout=timeout, cancel=cancel)
            ok = True
        finally:
            if not ok:
                shutil.rmtree(repo, ignore_errors=True)

    def _set_config(
        self,
        repo: str,
        key: str,
        value: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> None:
        self._run(
            "config",
            ["config", "--local", "--replace-all", key, value],
            repo=repo,
            timeout=_timeout(timeout, DEFAULT_WRITE_TIMEOUT),
            cancel=cancel,
        )

    def _remove_hooks(self, repo: str) -> None:
        hooks = os.path.join(repo, "hooks")
        try:
            os.lstat(hooks)
        except FileNotFoundError:
            return
        if os.path.islink(hooks) or not os.path.isdir(hooks):
            raise UnrelatedRepository(
                "gitstore: existing repository is not managed for this app"
            )
        for entry in os.scandir(hooks):
            path = os.path.join(hooks, entry.name)
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(path)
            else:
                os.unlink(path)

    def _validate_repo(
        self,
        repo: str,
        app_id: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> None:
        try:
            _check_directory(repo)
        except FileNotFoundError as exc:
            raise NotInitialized(
                f"gitstore: repository is not initialized: {app_id}"
            ) from exc
        config_path = os.path.join(repo, "config")
        head_path = os.path.join(repo, "HEAD")
        for path in (config_path, head_path):
            try:
                os.lstat(path)
            except FileNotFoundError as exc:
                raise UnrelatedRepository(
                    "gitstore: missing or unsafe repository file"
                ) from exc
            if os.path.islink(path) or not os.path.isfile(path):
                raise UnrelatedRepository(
                    "gitstore: missing or unsafe repository file"
                )
        for name in ("objects", "refs"):
            path = os.path.join(repo, name)
            try:
                os.lstat(path)
            except FileNotFoundError as exc:
                raise UnrelatedRepository(
                    "gitstore: missing or unsafe repository directory"
                ) from exc
            if os.path.islink(path) or not os.path.isdir(path):
                raise UnrelatedRepository(
                    "gitstore: missing or unsafe repository directory"
                )
        for name in (
            os.path.join("objects", "info", "alternates"),
            "commondir",
            "worktrees",
        ):
            path = os.path.join(repo, name)
            if os.path.lexists(path):
                raise UnrelatedRepository(
                    "gitstore: repository contains unsupported Git state"
                )

        bare = self._run(
            "inspect",
            ["rev-parse", "--is-bare-repository"],
            repo=repo,
            read_only=True,
            timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
            cancel=cancel,
        )
        if bare.decode("utf-8", "replace").strip() != "true":
            raise UnrelatedRepository(
                "gitstore: repository is not a supported bare repository"
            )
        object_format = self._run(
            "inspect",
            ["rev-parse", "--show-object-format"],
            repo=repo,
            read_only=True,
            timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
            cancel=cancel,
        )
        if object_format.decode("utf-8", "replace").strip() != "sha1":
            raise UnrelatedRepository(
                "gitstore: repository object format is unsupported"
            )
        app_ids = self._config_values(
            repo, "easley.appid", timeout=timeout, cancel=cancel
        )
        if app_ids != [app_id]:
            raise UnrelatedRepository(
                "gitstore: repository marker does not match the app"
            )
        formats = self._config_values(
            repo, "easley.repositoryformat", timeout=timeout, cancel=cancel
        )
        if formats != [REPOSITORY_FORMAT]:
            raise UnrelatedRepository(
                "gitstore: repository format is unsupported"
            )

    def _config_values(
        self,
        repo: str,
        key: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> list[str]:
        try:
            output = self._run(
                "config",
                ["config", "--local", "--no-includes", "--get-all", key],
                repo=repo,
                read_only=True,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except CommandFailed as exc:
            if exc.returncode == 1:
                return []
            raise
        text = output.decode("utf-8")
        if text.endswith("\n"):
            text = text[:-1]
        if text == "":
            return []
        return text.split("\n")

    def _head(
        self,
        repo: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> str:
        try:
            output = self._run(
                "head",
                ["rev-parse", "--verify", "--quiet", ACCEPTED_REF],
                repo=repo,
                read_only=True,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except CommandFailed as exc:
            if exc.returncode == 1:
                return ""
            raise Corrupt("gitstore: history is missing or corrupt") from exc
        oid = output.decode("ascii", "replace").strip()
        if oid == "":
            return ""
        if not valid_oid(oid):
            raise Corrupt("gitstore: accepted ref does not name a commit")
        try:
            self._run(
                "head",
                ["cat-file", "-e", oid + "^{commit}"],
                repo=repo,
                read_only=True,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except GitCancelled:
            raise
        except GitStoreError as exc:
            raise Corrupt("gitstore: accepted commit object is missing") from exc
        return oid

    def head(
        self,
        app_id: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> str:
        """Return the accepted commit, or an empty string when history is empty."""
        repo = self._read_repo(app_id)
        return self._head(repo, timeout=timeout, cancel=cancel)

    def _ensure_commit(
        self,
        repo: str,
        oid: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> None:
        if not valid_oid(oid):
            raise InvalidInput("gitstore: invalid input: invalid commit id")
        try:
            self._run(
                "read",
                ["cat-file", "-e", oid + "^{commit}"],
                repo=repo,
                read_only=True,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except GitCancelled:
            raise
        except GitStoreError as exc:
            raise NotFound(f"gitstore: commit not found: {oid}") from exc

    def _ref_exists(
        self,
        repo: str,
        ref: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> bool:
        try:
            self._run(
                "ref",
                ["rev-parse", "--verify", "--quiet", ref],
                repo=repo,
                read_only=True,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except CommandFailed as exc:
            if exc.returncode == 1:
                return False
            raise
        return True

    def create(
        self,
        app_id: str,
        parent: str,
        files: list[GitFile] | tuple[GitFile, ...],
        metadata: Metadata,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> str:
        """Write one complete source tree as a new commit pinned by a candidate ref."""
        if parent and not valid_oid(parent):
            raise InvalidInput("gitstore: invalid input: invalid parent commit")
        repo = self._read_repo(app_id)
        current = self._head(repo, timeout=timeout, cancel=cancel)
        if parent == "" and current != "":
            raise Conflict(
                "gitstore: accepted history changed: cannot add a root commit"
            )
        meta = normalize_metadata(metadata)
        if parent:
            self._ensure_commit(repo, parent, timeout=timeout, cancel=cancel)
            previous = self._read_commit_meta(
                repo, parent, timeout=timeout, cancel=cancel
            )
            if meta.version <= previous.metadata.version:
                raise InvalidInput(
                    "gitstore: invalid input: revision version is not increasing"
                )
        normalized = normalize_files(files)
        message = encode_metadata(meta)

        ref = ""
        for _ in range(3):
            suffix = secrets.token_hex(16)
            candidate = CANDIDATE_PREFIX + suffix
            if not self._ref_exists(
                repo, candidate, timeout=timeout, cancel=cancel
            ):
                ref = candidate
                break
        if ref == "":
            raise Conflict("gitstore: accepted history changed: no candidate ref")

        stream = _build_import_stream(ref, parent, normalized, meta, message)
        self._run(
            "create",
            ["fast-import", "--quiet", "--done", "--date-format=raw"],
            repo=repo,
            timeout=_timeout(timeout, DEFAULT_WRITE_TIMEOUT),
            stdin=stream,
            cancel=cancel,
        )
        try:
            output = self._run(
                "create",
                ["rev-parse", "--verify", "--quiet", ref + "^{commit}"],
                repo=repo,
                read_only=True,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except GitCancelled:
            raise
        except GitStoreError as exc:
            raise Corrupt("gitstore: read new candidate failed") from exc
        commit = output.decode("ascii", "replace").strip()
        if not valid_oid(commit):
            raise Corrupt("gitstore: candidate ref does not name a commit")
        written = self._read_commit_meta(
            repo, commit, timeout=timeout, cancel=cancel
        )
        if written.parent != parent or written.metadata != meta:
            raise Corrupt("gitstore: written commit does not match its metadata")
        return commit

    def accept(
        self,
        app_id: str,
        expected: str,
        commit: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> None:
        """Atomically advance ``refs/heads/main`` from ``expected`` to ``commit``."""
        if expected and not valid_oid(expected):
            raise InvalidInput("gitstore: invalid input: invalid expected commit")
        if not valid_oid(commit):
            raise InvalidInput("gitstore: invalid input: invalid commit")
        repo = self._read_repo(app_id)
        current = self._head(repo, timeout=timeout, cancel=cancel)
        if current == commit:
            return
        if current != expected:
            raise Conflict(f"gitstore: accepted history changed: accepted head is {current}")
        self._ensure_commit(repo, commit, timeout=timeout, cancel=cancel)
        following = self._read_commit_meta(
            repo, commit, timeout=timeout, cancel=cancel
        )
        if following.parent != expected:
            raise Conflict(
                "gitstore: accepted history changed: commit does not extend "
                "the expected history"
            )
        if expected:
            previous = self._read_commit_meta(
                repo, expected, timeout=timeout, cancel=cancel
            )
            if following.metadata.version <= previous.metadata.version:
                raise Conflict(
                    "gitstore: accepted history changed: revision version is "
                    "not increasing"
                )
        old = expected or ZERO_OID
        try:
            self._run(
                "accept",
                ["update-ref", "--no-deref", ACCEPTED_REF, commit, old],
                repo=repo,
                timeout=_timeout(timeout, DEFAULT_WRITE_TIMEOUT),
                cancel=cancel,
            )
        except GitCancelled:
            raise
        except GitStoreError as exc:
            current = self._head(repo, timeout=timeout, cancel=cancel)
            if current == commit:
                return
            if current != expected:
                raise Conflict(
                    "gitstore: accepted history changed: accepted head changed"
                ) from exc
            raise
        verified = self._head(repo, timeout=timeout, cancel=cancel)
        if verified != commit:
            raise Corrupt("gitstore: accepted ref did not advance as requested")

    def read(
        self,
        app_id: str,
        commit: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> tuple[Commit, tuple[GitFile, ...]]:
        """Return commit metadata and the exact source tree."""
        if not valid_oid(commit):
            raise InvalidInput("gitstore: invalid input: invalid commit")
        repo = self._read_repo(app_id)
        return self._read(repo, commit, timeout=timeout, cancel=cancel)

    def _read(
        self,
        repo: str,
        commit: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> tuple[Commit, tuple[GitFile, ...]]:
        parsed = self._read_commit_meta(
            repo, commit, timeout=timeout, cancel=cancel
        )
        entries = self._read_tree(repo, commit, timeout=timeout, cancel=cancel)
        contents = self._read_blobs(
            repo, entries, timeout=timeout, cancel=cancel
        )
        expanded = 0
        for entry in entries:
            expanded += len(contents[entry.oid])
            if expanded > MAX_TOTAL_BYTES:
                raise Corrupt("gitstore: expanded source tree is too large")
        files = tuple(
            GitFile(path=entry.path, content=contents[entry.oid])
            for entry in entries
        )
        return parsed, files

    def _read_commit_meta(
        self,
        repo: str,
        commit: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> Commit:
        if not valid_oid(commit):
            raise InvalidInput("gitstore: invalid input: invalid commit")
        self._ensure_commit(repo, commit, timeout=timeout, cancel=cancel)
        try:
            output = self._run(
                "read",
                ["cat-file", "commit", commit],
                repo=repo,
                read_only=True,
                stdout_limit=MAX_COMMIT_BYTES,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except GitCancelled:
            raise
        except GitStoreError as exc:
            raise Corrupt("gitstore: read commit object") from exc
        parsed = _parse_commit(commit, output)
        if parsed.parent:
            try:
                self._ensure_commit(
                    repo, parsed.parent, timeout=timeout, cancel=cancel
                )
            except NotFound as exc:
                raise Corrupt("gitstore: parent commit is missing") from exc
        return parsed

    def _read_tree(
        self,
        repo: str,
        commit: str,
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> list[_TreeEntry]:
        try:
            output = self._run(
                "read",
                ["ls-tree", "-r", "-z", "--full-tree", commit],
                repo=repo,
                read_only=True,
                stdout_limit=MAX_TREE_BYTES,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except GitCancelled:
            raise
        except GitStoreError as exc:
            raise Corrupt("gitstore: list source tree") from exc
        entries: list[_TreeEntry] = []
        seen: set[str] = set()
        for record in output.split(b"\0"):
            if not record:
                continue
            tab = record.find(b"\t")
            if tab < 0:
                raise Corrupt("gitstore: malformed tree entry")
            header = record[:tab].split()
            if (
                len(header) != 3
                or header[0] != b"100644"
                or header[1] != b"blob"
                or not valid_oid(header[2].decode("ascii", "replace"))
            ):
                raise Corrupt("gitstore: unsupported tree entry")
            try:
                path = record[tab + 1 :].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise Corrupt("gitstore: unsafe path in source tree") from exc
            try:
                validate_path(path)
            except InvalidInput as exc:
                raise Corrupt("gitstore: unsafe path in source tree") from exc
            if path in seen:
                raise Corrupt("gitstore: duplicate path in source tree")
            seen.add(path)
            entries.append(
                _TreeEntry(path=path, oid=header[2].decode("ascii"))
            )
        if len(entries) > MAX_FILES:
            raise Corrupt("gitstore: source tree has too many files")
        try:
            _check_file_conflicts(
                [GitFile(path=entry.path, content=b"") for entry in entries]
            )
        except InvalidInput as exc:
            raise Corrupt("gitstore: conflicting paths in source tree") from exc
        return entries

    def _read_blobs(
        self,
        repo: str,
        entries: list[_TreeEntry],
        *,
        timeout: float | None = None,
        cancel: CancelToken | None = None,
    ) -> dict[str, bytes]:
        contents: dict[str, bytes] = {}
        if not entries:
            return contents
        unique: list[str] = []
        for entry in entries:
            if entry.oid not in contents:
                contents[entry.oid] = b""
                unique.append(entry.oid)
        stdin = ("\n".join(unique) + "\n").encode("ascii")
        limit = MAX_TOTAL_BYTES + len(unique) * 256 + 4096
        try:
            output = self._run(
                "read",
                ["cat-file", "--batch"],
                repo=repo,
                read_only=True,
                stdin=stdin,
                stdout_limit=limit,
                timeout=_timeout(timeout, DEFAULT_READ_TIMEOUT),
                cancel=cancel,
            )
        except GitCancelled:
            raise
        except GitStoreError as exc:
            raise Corrupt("gitstore: read source blobs") from exc
        offset = 0
        index = 0
        total = 0
        length = len(output)
        while offset < length:
            line_end = output.find(b"\n", offset)
            if line_end < 0:
                raise Corrupt("gitstore: malformed blob header")
            header = output[offset:line_end].split()
            offset = line_end + 1
            if len(header) == 2 and header[1] == b"missing":
                raise Corrupt("gitstore: source blob is missing")
            if len(header) != 3 or header[1] != b"blob" or index >= len(unique):
                raise Corrupt("gitstore: malformed blob header")
            oid = header[0].decode("ascii", "replace")
            try:
                size = int(header[2])
            except ValueError as exc:
                raise Corrupt("gitstore: invalid blob size") from exc
            if size < 0 or size > MAX_FILE_BYTES:
                raise Corrupt("gitstore: invalid blob size")
            if oid != unique[index]:
                raise Corrupt("gitstore: unexpected blob object")
            if length < offset + size + 1:
                raise Corrupt("gitstore: truncated blob content")
            content = output[offset : offset + size]
            if output[offset + size] != 0x0A:
                raise Corrupt("gitstore: malformed blob terminator")
            total += size
            if total > MAX_TOTAL_BYTES:
                raise Corrupt("gitstore: source tree is too large")
            contents[oid] = content
            offset += size + 1
            index += 1
        if index != len(unique):
            raise Corrupt("gitstore: missing blob response")
        return contents

    def _run(
        self,
        op: str,
        args: list[str],
        *,
        repo: str | None = None,
        timeout: float | None = None,
        stdin: bytes | None = None,
        stdout_limit: int | None = None,
        read_only: bool = False,
        with_config: bool = True,
        cancel: CancelToken | None = None,
    ) -> bytes:
        if timeout is None:
            timeout = DEFAULT_READ_TIMEOUT
        deadline = time.monotonic() + timeout
        if cancel is not None and cancel.deadline is not None:
            deadline = min(deadline, cancel.deadline)

        command = [self.git_path]
        if repo is not None:
            command.extend(["--git-dir", repo])
        if with_config:
            for key, value in self._config_pairs():
                command.extend(["-c", f"{key}={value}"])
        command.extend(args)

        process = subprocess.Popen(
            command,
            cwd=self.root,
            env=self._environment(read_only),
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        stdout_buffer = _BoundedBuffer(
            stdout_limit if stdout_limit is not None else MAX_OUTPUT_BYTES
        )
        stderr_buffer = _BoundedBuffer(MAX_STDERR_BYTES)
        assert process.stdout is not None
        assert process.stderr is not None
        pumps = [
            threading.Thread(
                target=_pump, args=(process.stdout, stdout_buffer), daemon=True
            ),
            threading.Thread(
                target=_pump, args=(process.stderr, stderr_buffer), daemon=True
            ),
        ]
        for pump in pumps:
            pump.start()

        writer: threading.Thread | None = None
        if stdin is not None:
            assert process.stdin is not None

            def write_stdin() -> None:
                try:
                    process.stdin.write(stdin)
                except (BrokenPipeError, OSError):
                    pass
                finally:
                    try:
                        process.stdin.close()
                    except OSError:
                        pass

            writer = threading.Thread(target=write_stdin, daemon=True)
            writer.start()

        cancelled = False
        timed_out = False
        try:
            while True:
                if process.poll() is not None:
                    break
                now = time.monotonic()
                if cancel is not None and cancel.is_set():
                    cancelled = True
                    _kill_group(process)
                    break
                if now >= deadline:
                    timed_out = True
                    _kill_group(process)
                    break
                time.sleep(0.02)
        finally:
            if process.poll() is None:
                _kill_group(process)
            process.wait(timeout=5)
            if writer is not None:
                writer.join(timeout=5)
            for pump in pumps:
                pump.join(timeout=5)

        if cancelled:
            raise GitCancelled(f"gitstore: {op}: cancelled")
        if timed_out:
            raise GitTimeout(f"gitstore: {op}: context deadline exceeded")
        if process.returncode != 0:
            raise CommandFailed(
                op,
                process.returncode,
                self._sanitize_detail(repo, stderr_buffer.bytes()),
            )
        if stdout_buffer.truncated:
            raise OutputLimit(f"gitstore: output limit: {op}")
        return stdout_buffer.bytes()

    def _config_pairs(self) -> tuple[tuple[str, str], ...]:
        return (
            ("core.hooksPath", self.workspace.hooks),
            ("core.attributesFile", os.devnull),
            ("core.excludesFile", os.devnull),
            ("core.fsmonitor", "false"),
            ("core.autocrlf", "false"),
            ("core.safecrlf", "false"),
            ("core.eol", "lf"),
            ("core.useReplaceRefs", "false"),
            ("commit.gpgSign", "false"),
            ("tag.gpgSign", "false"),
            ("gpg.program", "/bin/false"),
            ("credential.helper", ""),
            ("core.askPass", ""),
            ("gc.auto", "0"),
            ("gc.autoDetach", "false"),
            ("maintenance.auto", "false"),
            ("receive.autogc", "false"),
            ("core.fsync", "all"),
            ("core.fsyncMethod", "fsync"),
            ("core.logAllRefUpdates", "false"),
            ("protocol.allow", "never"),
        )

    def _environment(self, read_only: bool) -> dict[str, str]:
        env = {
            "PATH": f"{posixpath.dirname(self.git_path)}:/usr/bin:/bin",
            "HOME": self.workspace.home,
            "TMPDIR": self.workspace.tmp,
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TEMPLATE_DIR": self.workspace.template,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "/bin/false",
            "SSH_ASKPASS": "/bin/false",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM": "0",
            "GIT_CEILING_DIRECTORIES": self.root,
        }
        if read_only:
            env["GIT_OPTIONAL_LOCKS"] = "0"
        return env

    def _sanitize_detail(self, repo: str | None, raw: bytes) -> str:
        text = raw.decode("utf-8", "replace")
        if repo is not None:
            text = text.replace(repo, "<repository>")
        text = text.replace(self.root, "<sources>")
        text = " ".join(text.split())
        if not text:
            return ""
        encoded = text.encode("utf-8")
        if len(encoded) > 400:
            encoded = encoded[:400]
            while encoded:
                try:
                    text = encoded.decode("utf-8")
                    break
                except UnicodeDecodeError:
                    encoded = encoded[:-1]
            else:
                text = ""
        return text

    def _check_git(self) -> None:
        try:
            output = self._run(
                "version",
                ["--version"],
                timeout=10.0,
                read_only=True,
                with_config=False,
            )
        except GitStoreError as exc:
            raise InvalidInput("gitstore: locate usable git") from exc
        match = _VERSION.search(output.decode("utf-8", "replace"))
        if match is None:
            raise InvalidInput("gitstore: unrecognized git version")
        major = int(match.group(1))
        minor = int(match.group(2))
        if major < MIN_GIT_MAJOR or (
            major == MIN_GIT_MAJOR and minor < MIN_GIT_MINOR
        ):
            raise InvalidInput(
                f"gitstore: git {MIN_GIT_MAJOR}.{MIN_GIT_MINOR} or later is required"
            )


def _pump(stream: BinaryIO, buffer: _BoundedBuffer) -> None:
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            buffer.write(chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            process.kill()
        except OSError:
            pass


def _new_workspace(root: str) -> _Workspace:
    digest = hashlib.sha256(root.encode("utf-8")).hexdigest()[:16]
    base = os.path.join(
        tempfile.gettempdir(), f"easley-gitstore-{os.getuid()}-{digest}"
    )
    home = os.path.join(base, "home")
    tmp = os.path.join(base, "tmp")
    hooks = os.path.join(base, "hooks")
    template = os.path.join(base, "template")
    for path in (base, home, tmp, hooks, template):
        _ensure_private_dir(path)
    return _Workspace(home=home, tmp=tmp, hooks=hooks, template=template)


def _ensure_private_dir(path: str) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            _ensure_private_dir(path)
        return
    if os.path.islink(path) or not os.path.isdir(path):
        raise InvalidInput(
            f"gitstore: private support path {path!r} is not a directory"
        )
    if info.st_uid != os.geteuid():
        raise InvalidInput(
            "gitstore: private support directory has an unexpected owner"
        )
    os.chmod(path, 0o700)


def _check_directory(path: str) -> None:
    os.lstat(path)
    if os.path.islink(path) or not os.path.isdir(path):
        raise UnrelatedRepository(
            "gitstore: existing repository is not managed for this app"
        )


def _chmod_repo(repo: str) -> None:
    try:
        entries = list(os.scandir(repo))
    except OSError as exc:
        raise UnrelatedRepository(
            f"gitstore: inspect new repository: {exc}"
        ) from exc
    os.chmod(repo, 0o700)
    for entry in entries:
        if entry.is_symlink():
            raise UnrelatedRepository(
                "gitstore: new repository contains a symlink"
            )
        if entry.is_dir(follow_symlinks=False):
            _chmod_repo(entry.path)
        else:
            os.chmod(entry.path, 0o600)


def _parse_commit(commit_id: str, raw: bytes) -> Commit:
    separator = raw.find(b"\n\n")
    if separator < 0:
        raise Corrupt("gitstore: commit has no message separator")
    try:
        header_lines = raw[:separator].decode("utf-8").split("\n")
    except UnicodeDecodeError as exc:
        raise Corrupt("gitstore: unsupported commit header") from exc
    tree = ""
    author = ""
    committer = ""
    parents: list[str] = []
    for line in header_lines:
        if line == "" or line.startswith(" "):
            raise Corrupt("gitstore: unsupported commit header")
        if line.startswith("tree "):
            if tree:
                raise Corrupt("gitstore: duplicate commit tree")
            tree = line[5:]
        elif line.startswith("parent "):
            parents.append(line[7:])
        elif line.startswith("author "):
            if author:
                raise Corrupt("gitstore: duplicate commit author")
            author = line[7:]
        elif line.startswith("committer "):
            if committer:
                raise Corrupt("gitstore: duplicate commit committer")
            committer = line[10:]
        else:
            raise Corrupt("gitstore: unsupported commit header")
    if not valid_oid(tree) or not author or not committer or len(parents) > 1:
        raise Corrupt("gitstore: malformed commit headers")
    parent = ""
    if parents:
        if not valid_oid(parents[0]):
            raise Corrupt("gitstore: invalid commit parent")
        parent = parents[0]
    metadata = decode_metadata(raw[separator + 2 :])
    author_name, author_mail, author_unix = _parse_person(author)
    committer_name, committer_mail, committer_unix = _parse_person(committer)
    expected_mail = author_email(metadata.author_id)
    if (
        author_name != AUTHOR_NAME
        or author_mail != expected_mail
        or committer_name != AUTHOR_NAME
        or committer_mail != expected_mail
        or author_unix != metadata.created_at.unix()  # type: ignore[union-attr]
        or committer_unix != metadata.created_at.unix()  # type: ignore[union-attr]
    ):
        raise Corrupt("gitstore: commit identity does not match its metadata")
    return Commit(id=commit_id, parent=parent, metadata=metadata)


def _parse_person(line: str) -> tuple[str, str, int]:
    open_at = line.rfind(" <")
    if open_at <= 0:
        raise Corrupt("gitstore: invalid commit person")
    rest = line[open_at + 2 :]
    close_at = rest.find(">")
    if close_at <= 0:
        raise Corrupt("gitstore: invalid commit person")
    name = line[:open_at]
    email = rest[:close_at]
    tail = rest[close_at + 1 :].strip().split()
    if name == "" or email == "" or len(tail) != 2 or tail[1] != "+0000":
        raise Corrupt("gitstore: invalid commit person")
    try:
        unix = int(tail[0])
    except ValueError as exc:
        raise Corrupt("gitstore: malformed person time") from exc
    return name, email, unix
