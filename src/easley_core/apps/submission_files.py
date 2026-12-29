"""Private exact-byte objects for resumable source submissions.

The on-disk layout is::

    <SUBMISSIONS_DIR>/ops/<operation id>/objects/<32 hex>.obj

Objects are server-named, immutable, regular files with private permissions.
Every write is fsynced together with its directory before the caller sees an
acknowledgement, and every read rechecks the opened descriptor as a regular
file of exactly the expected size. A missing, resized, symlinked or non-regular
object fails closed as unavailable staged data.
"""

from __future__ import annotations

import errno
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

OBJECT_OVERHEAD = 1024
"""Conservative per-object capacity charge for filesystem metadata."""

MAX_STAGED_FILE_BYTES = 2 << 20
"""Largest decoded file accepted in one staged object."""

_OBJECT_NAME_BYTES = 16
_UNSUPPORTED_DIR_SYNC = {errno.EINVAL, errno.ENOTSUP, errno.ENOSYS}


class SubmissionFileError(Exception):
    """A private staged-storage failure with a stable protocol error code."""

    def __init__(self, code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable


def _invalid_reference() -> SubmissionFileError:
    return SubmissionFileError("invalid_request", "Invalid submission reference.")


def _invalid_object() -> SubmissionFileError:
    return SubmissionFileError("invalid_request", "Invalid staged object.")


def _staging_unavailable() -> SubmissionFileError:
    return SubmissionFileError(
        "staging_unavailable", "Staged data is unavailable.", retryable=True
    )


def _corrupt_staged() -> SubmissionFileError:
    return SubmissionFileError(
        "staged_source_unavailable",
        "Easley detected corrupted staged source and cannot use it. Cancel this "
        "upload and submit those bytes again.",
    )


def valid_operation_id(value: str) -> bool:
    """Report whether ``value`` is a bounded opaque operation identifier."""
    if not (8 <= len(value) <= 128):
        return False
    return all(
        character == "_"
        or character == "-"
        or "0" <= character <= "9"
        or "a" <= character <= "z"
        or "A" <= character <= "Z"
        for character in value
    )


def valid_object_name(value: str) -> bool:
    """Report whether ``value`` is a server-generated object name."""
    if not value.endswith(".obj"):
        return False
    stem = value[:-4]
    if len(stem) != 32:
        return False
    try:
        bytes.fromhex(stem)
    except ValueError:
        return False
    return True


def _sync_dir(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except FileNotFoundError:
        return
    except OSError as exc:  # pragma: no cover - platform dependent
        raise SubmissionFileError(
            "staging_unavailable", "Easley could not sync staged data.", retryable=True
        ) from exc
    try:
        os.fsync(descriptor)
    except OSError as exc:
        if exc.errno not in _UNSUPPORTED_DIR_SYNC:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not sync staged data.",
                retryable=True,
            ) from exc
    finally:
        os.close(descriptor)


def _secure_components(root: Path, target: Path) -> None:
    try:
        relative = target.relative_to(root)
    except ValueError as exc:
        raise SubmissionFileError(
            "staging_unavailable", "Easley could not resolve staged data."
        ) from exc
    current = root
    for part in relative.parts:
        if part in ("", "."):
            continue
        current = current / part
        try:
            current.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not inspect staged data.",
                retryable=True,
            ) from exc
        if current.is_symlink():
            raise SubmissionFileError(
                "staging_unavailable", "Staged data is unavailable."
            )
        if not current.is_dir():
            raise SubmissionFileError(
                "staging_unavailable", "Staged data is unavailable."
            )


@dataclass(slots=True)
class Ownership:
    """Measured private-staging ownership for one operation."""

    bytes: int
    objects: int


class SubmissionFiles:
    """Own the private, operation-scoped object directory tree."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root).resolve()
        self._ops_dir = self.root / "ops"

    def ensure_root(self) -> None:
        """Create the private staging root and reject a symlinked replacement."""
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            self.root.lstat()
        except OSError as exc:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not inspect staged data.",
                retryable=True,
            ) from exc
        if self.root.is_symlink() or not self.root.is_dir():
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not use the configured staging directory.",
            )
        os.chmod(self.root, 0o700)

    @property
    def ops_dir(self) -> Path:
        return self._ops_dir

    def operation_dir(self, operation_id: str) -> Path:
        return self._ops_dir / operation_id

    def objects_dir(self, operation_id: str) -> Path:
        return self.operation_dir(operation_id) / "objects"

    def ensure_operation(self, operation_id: str) -> None:
        """Create one operation-owned directory tree and durably sync parents."""
        if not valid_operation_id(operation_id):
            raise _invalid_reference()
        self.ensure_root()
        directory = self.objects_dir(operation_id)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.operation_dir(operation_id), 0o700)
        os.chmod(directory, 0o700)
        _secure_components(self.root, directory)
        _sync_dir(self._ops_dir)
        _sync_dir(self.operation_dir(operation_id))

    def put(self, operation_id: str, data: bytes) -> str:
        """Write one new immutable object and return its server-generated name."""
        return self.put_reader(operation_id, data)[0]

    def put_reader(self, operation_id: str, data: bytes) -> tuple[str, int]:
        """Write exact bytes to a new object and return its name and size."""
        self.ensure_operation(operation_id)
        name = secrets.token_hex(_OBJECT_NAME_BYTES) + ".obj"
        path = self.objects_dir(operation_id) / name
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            descriptor = os.open(path, flags, 0o600)
        except OSError as exc:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not store that change.",
                retryable=True,
            ) from exc
        try:
            os.fchmod(descriptor, 0o600)
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(descriptor, view[written:])
            os.fsync(descriptor)
        except OSError as exc:
            _unlink(path)
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not store that change.",
                retryable=True,
            ) from exc
        finally:
            os.close(descriptor)
        try:
            _sync_dir(self.objects_dir(operation_id))
        except SubmissionFileError:
            _unlink(path)
            raise
        return name, len(data)

    def read_bounded(self, operation_id: str, name: str, want: int) -> bytes:
        """Read exactly ``want`` bytes from one verified regular object."""
        if not valid_object_name(name):
            raise _invalid_object()
        if want < 0 or want > MAX_STAGED_FILE_BYTES:
            raise _corrupt_staged()
        directory = self.objects_dir(operation_id)
        if not directory.exists():
            raise _corrupt_staged()
        _secure_components(self.root, directory)
        path = directory / name
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            descriptor = os.open(path, flags)
        except FileNotFoundError as exc:
            raise _corrupt_staged() from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _staging_unavailable() from exc
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not read staged data.",
                retryable=True,
            ) from exc
        try:
            info = os.fstat(descriptor)
            if not _is_regular(info):
                raise _staging_unavailable()
            if info.st_size != want:
                raise _corrupt_staged()
            chunks: list[bytes] = []
            remaining = want + 1
            while remaining > 0:
                chunk = os.read(descriptor, min(remaining, 1 << 20))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
        except OSError as exc:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not read staged data.",
                retryable=True,
            ) from exc
        finally:
            os.close(descriptor)
        if len(data) != want:
            raise _corrupt_staged()
        return data

    def remove(self, operation_id: str, name: str) -> None:
        """Unlink one object and sync its directory; a missing object is fine."""
        if not valid_object_name(name):
            raise _invalid_object()
        path = self.objects_dir(operation_id) / name
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not remove staged data.",
                retryable=True,
            ) from exc
        _sync_dir(self.objects_dir(operation_id))

    def remove_operation(self, operation_id: str) -> None:
        """Remove one operation-owned directory and its objects."""
        if not valid_operation_id(operation_id):
            raise _invalid_reference()
        directory = self.operation_dir(operation_id)
        try:
            if directory.is_symlink():
                directory.unlink()
            elif directory.exists():
                _remove_tree(directory)
        except OSError as exc:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not remove staged data.",
                retryable=True,
            ) from exc
        _sync_dir(self._ops_dir)

    def list_objects(self, operation_id: str) -> dict[str, int]:
        """List operation objects with their sizes, failing closed on odd entries."""
        directory = self.objects_dir(operation_id)
        try:
            entries = list(os.scandir(directory))
        except FileNotFoundError:
            return {}
        except OSError as exc:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not list staged data.",
                retryable=True,
            ) from exc
        objects: dict[str, int] = {}
        for entry in entries:
            if not valid_object_name(entry.name):
                raise _staging_unavailable()
            try:
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    raise _staging_unavailable()
                objects[entry.name] = entry.stat(follow_symlinks=False).st_size
            except OSError as exc:
                raise SubmissionFileError(
                    "staging_unavailable",
                    "Easley could not inspect staged data.",
                    retryable=True,
                ) from exc
        return objects

    def operations_on_disk(self) -> list[str]:
        """List registered operation directories in byte order."""
        try:
            entries = list(os.scandir(self._ops_dir))
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise SubmissionFileError(
                "staging_unavailable",
                "Easley could not list staged operations.",
                retryable=True,
            ) from exc
        return sorted(
            entry.name
            for entry in entries
            if entry.is_dir(follow_symlinks=False)
            and valid_operation_id(entry.name)
        )

    def ownership(self, operation_id: str) -> Ownership:
        """Measure one operation's recorded object and directory ownership."""
        objects = self.list_objects(operation_id)
        total_bytes = sum(size + OBJECT_OVERHEAD for size in objects.values())
        total_objects = len(objects)
        for directory in (
            self.operation_dir(operation_id),
            self.objects_dir(operation_id),
        ):
            try:
                directory.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise SubmissionFileError(
                    "staging_unavailable",
                    "Easley could not inspect staged data.",
                    retryable=True,
                ) from exc
            if directory.is_symlink() or not directory.is_dir():
                raise _staging_unavailable()
            total_bytes += OBJECT_OVERHEAD
            total_objects += 1
        return Ownership(total_bytes, total_objects)

    def sync_owned(self, operation_id: str) -> None:
        """Sync the operation hierarchy before any accounting reduction."""
        for directory in (
            self.objects_dir(operation_id),
            self.operation_dir(operation_id),
            self._ops_dir,
        ):
            try:
                directory.lstat()
            except FileNotFoundError:
                continue
            if directory.is_symlink() or not directory.is_dir():
                raise _staging_unavailable()
            _sync_dir(directory)


def _is_regular(info: os.stat_result) -> bool:
    import stat as _stat

    return _stat.S_ISREG(info.st_mode)


def _unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _remove_tree(path: Path) -> None:
    import shutil

    shutil.rmtree(path)
