"""Bounded cross-process advisory locks for source and runtime operations.

Keys map to permanent stripe files in a versioned namespace. Source writes take
``source:<app-id>``, runtime work takes ``app:<app-id>``, and neither namespace
shares an inode. No database transaction is held while waiting on a file lock.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import stat
import threading
import time
from collections.abc import Iterator
from typing import Any

STRIPE_COUNT = 256

NAMESPACE_SOURCE = "source"
NAMESPACE_OPERATION = "operation"
NAMESPACE_CANDIDATE = "candidate"
NAMESPACE_GENERAL = "general"

_POLL_SECONDS = 0.015
_NAMESPACES = frozenset(
    {NAMESPACE_SOURCE, NAMESPACE_OPERATION, NAMESPACE_CANDIDATE, NAMESPACE_GENERAL}
)


class LockError(Exception):
    """A source or runtime lock could not be created, opened or acquired."""


class LockCancelled(LockError):
    """A waiting lock acquisition was cancelled by its caller."""


class LockTimeout(LockCancelled):
    """A waiting lock acquisition exceeded its deadline."""


class Handle:
    """A held lock. ``release`` is idempotent and the handle is a context manager."""

    def __init__(self, descriptor: int) -> None:
        self._descriptor = descriptor
        self._released = False
        self._guard = threading.Lock()

    def release(self) -> None:
        """Release the lock and close its descriptor."""
        with self._guard:
            if self._released:
                return
            self._released = True
            descriptor = self._descriptor
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    def __enter__(self) -> "Handle":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.release()


class Manager:
    """Provide short cross-process advisory locks in a shared lock root."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = os.fspath(root)

    def path(self, key: str) -> str:
        """Return the permanent stripe file path for ``key``."""
        name = (
            f"v1-{namespace_of(key)}-{stripe_index(key):03d}.lock"
        )
        return os.path.join(self.root, name)

    def acquire(
        self,
        key: str,
        *,
        timeout: float | None = None,
        cancel: Any = None,
    ) -> Handle:
        """Block until the exclusive lock for ``key`` is held or cancelled."""
        descriptor = self._open(key)
        deadline = time.monotonic() + timeout if timeout is not None else None
        cancellation_deadline = getattr(cancel, "deadline", None)
        if cancellation_deadline is not None:
            deadline = (
                cancellation_deadline
                if deadline is None
                else min(deadline, cancellation_deadline)
            )
        while True:
            try:
                fcntl.flock(
                    descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB
                )
            except OSError as exc:
                if exc.errno not in (errno.EWOULDBLOCK, errno.EAGAIN):
                    os.close(descriptor)
                    raise LockError(
                        f"easley source lock: lock: {exc}"
                    ) from exc
                if _cancelled(cancel):
                    os.close(descriptor)
                    raise LockCancelled("easley source lock: cancelled")
                if deadline is not None and time.monotonic() >= deadline:
                    os.close(descriptor)
                    raise LockTimeout("easley source lock: deadline exceeded")
                time.sleep(_POLL_SECONDS)
                continue
            return Handle(descriptor)

    def try_acquire(self, key: str) -> Handle | None:
        """Take the lock only when it is immediately available."""
        descriptor = self._open(key)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(descriptor)
            if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                return None
            raise LockError(f"easley source lock: lock: {exc}") from exc
        return Handle(descriptor)

    def _open(self, key: str) -> int:
        self._ensure_root()
        path = self.path(key)
        flags = (
            os.O_CREAT
            | os.O_RDWR
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            descriptor = os.open(path, flags, 0o600)
        except OSError as exc:
            raise LockError(f"easley source lock: open lock: {exc}") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise LockError(
                    "easley source lock: lock path is not a regular file"
                )
            if info.st_uid != os.geteuid():
                raise LockError(
                    "easley source lock: lock file has an unexpected owner"
                )
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def _ensure_root(self) -> None:
        try:
            os.makedirs(self.root, mode=0o700, exist_ok=True)
            info = os.lstat(self.root)
        except OSError as exc:
            raise LockError(
                f"easley source lock: create lock root: {exc}"
            ) from exc
        if os.path.islink(self.root) or not os.path.isdir(self.root):
            raise LockError("easley source lock: lock root is not a directory")
        if info.st_uid != os.geteuid():
            raise LockError(
                "easley source lock: lock root has an unexpected owner"
            )


def _cancelled(cancel: Any) -> bool:
    if cancel is None:
        return False
    checker = getattr(cancel, "is_set", None)
    if checker is not None:
        return bool(checker())
    return bool(cancel)


def namespace_of(key: str) -> str:
    """Return the stripe namespace a key belongs to."""
    if key.startswith("source:"):
        return NAMESPACE_SOURCE
    if key.startswith("operation:"):
        return NAMESPACE_OPERATION
    if key.startswith("candidate:"):
        return NAMESPACE_CANDIDATE
    return NAMESPACE_GENERAL


def stripe_index(key: str) -> int:
    """Return the fixed stripe index a key maps to."""
    digest = hashlib.sha256(key.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % STRIPE_COUNT


def runtime_key(app_id: str) -> str:
    """Identify one immutable app's runtime."""
    return "app:" + app_id


def source_key(app_id: str) -> str:
    """Identify one immutable app's source."""
    return "source:" + app_id


def operation_key(operation_id: str) -> str:
    """Identify one submission operation."""
    return "operation:" + operation_id


def candidate_key(snapshot_ref: str) -> str:
    """Identify one publication candidate before it has a durable snapshot."""
    return "candidate:" + snapshot_ref


def root(submissions_dir: str | os.PathLike[str]) -> str:
    """Resolve the shared lock root under ``submissions_dir``."""
    absolute = os.path.abspath(os.fspath(submissions_dir))
    return os.path.join(os.path.normpath(absolute), "locks")


def iter_stripes(manager: Manager) -> Iterator[str]:
    """Yield existing permanent stripe file names in ``manager.root``."""
    try:
        entries = os.scandir(manager.root)
    except FileNotFoundError:
        return
    with entries:
        for entry in entries:
            if entry.name.startswith("v1-") and entry.name.endswith(".lock"):
                yield entry.name
