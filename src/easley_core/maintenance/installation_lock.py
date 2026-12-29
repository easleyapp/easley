"""Cross-process installation lock for serving and offline maintenance.

One lock file lives beside the canonical database path so its name survives
restores that replace the database file with a new inode. Serving processes and
ordinary operator work hold the lock shared; destructive offline reset and
restore hold it exclusively and refuse storage roots that overlap the lock
path. Existing configurations whose database is inside a storage root can
therefore keep serving and reading while destructive maintenance refuses them.
Acquisitions are non-blocking so a busy or unreadable lock fails without waiting
inside a database transaction.
"""

from __future__ import annotations

import errno
import fcntl
import os
import stat
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Self

_LOCK_SUFFIX = ".easley-installation.lock"


class InstallationLockError(Exception):
    """The installation lock could not be created, opened or acquired."""


class InstallationLockBusy(InstallationLockError):
    """Another process holds a conflicting installation lock."""


class InstallationLock:
    """One held shared or exclusive installation lock."""

    def __init__(self, descriptor: int, path: Path) -> None:
        self._descriptor = descriptor
        self._path = path
        self._released = False
        self._guard = threading.Lock()

    @property
    def path(self) -> Path:
        """Return the stable lock file path this handle holds."""
        return self._path

    def release(self) -> None:
        """Release and close the lock descriptor."""
        with self._guard:
            if self._released:
                return
            self._released = True
            descriptor = self._descriptor
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.release()


def lock_path(db_path: str | os.PathLike[str]) -> Path:
    """Return the stable lock file path for one canonical database location."""
    canonical = physical_path(db_path)
    return canonical.with_name(f".{canonical.name}{_LOCK_SUFFIX}")


def physical_path(path: str | os.PathLike[str]) -> Path:
    """Resolve a configured path in the same order as the database."""
    raw = os.fspath(path)
    if not raw.strip():
        raise InstallationLockError("storage path is empty")
    try:
        return Path(raw).resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise InstallationLockError(f"resolve storage path: {exc}") from exc


def offline_path(value: str, label: str, *, directory: bool) -> Path:
    """Resolve a destructive destination without traversing any symlink."""
    if not value.strip():
        raise InstallationLockError(f"{label} is empty")
    absolute = Path.cwd() / value
    path = Path(os.sep)
    parts = absolute.parts[1:]
    for index, component in enumerate(parts):
        if component == "..":
            if not path.is_dir():
                raise InstallationLockError(f"{label} traverses a missing directory: {path}")
            path = path.parent
            continue
        path /= component
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(mode):
            raise InstallationLockError(f"refusing symbolic link {label}: {path}")
        if directory or index < len(parts) - 1:
            if not stat.S_ISDIR(mode):
                raise InstallationLockError(f"{label} is not a directory: {path}")
        elif not stat.S_ISREG(mode):
            raise InstallationLockError(f"{label} is not a regular file: {path}")
    if path == path.parent:
        raise InstallationLockError(f"refusing filesystem root as {label}: {path}")
    return path


def overlaps(first: Path, second: Path) -> bool:
    """Check whether either resolved path contains the other."""
    return first.is_relative_to(second) or second.is_relative_to(first)


def acquire(
    db_path: str | os.PathLike[str],
    *,
    exclusive: bool = False,
    protected_roots: Iterable[str | os.PathLike[str]] = (),
) -> InstallationLock:
    """Acquire the installation lock immediately or raise safely.

    Shared acquisitions exclude destructive offline maintenance while keeping
    existing configurations whose database sits inside a storage root serving
    and readable. Exclusive acquisitions also refuse ``protected_roots`` that
    overlap the lock file path, because only destructive maintenance could
    replace the lock file.
    """
    path = lock_path(db_path)
    if exclusive:
        lock_physical = physical_path(path)
        for root in protected_roots:
            if overlaps(physical_path(root), lock_physical):
                raise InstallationLockError(
                    "installation lock path overlaps a configured storage tree"
                )
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise InstallationLockError(
            f"create installation lock directory: {exc}"
        ) from exc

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
        raise InstallationLockError(f"open installation lock: {exc}") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise InstallationLockError(
                "installation lock path is not a regular file"
            )
        if info.st_uid != os.geteuid():
            raise InstallationLockError(
                "installation lock has an unexpected owner"
            )
        if stat.S_IMODE(info.st_mode) & 0o077:
            try:
                os.fchmod(descriptor, 0o600)
            except OSError as exc:
                raise InstallationLockError(
                    f"make installation lock private: {exc}"
                ) from exc
        operation = (
            fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        ) | fcntl.LOCK_NB
        try:
            fcntl.flock(descriptor, operation)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                raise InstallationLockBusy(
                    "installation lock is held by another Easley process; "
                    "stop the serving process or wait for offline maintenance"
                ) from exc
            raise InstallationLockError(
                f"lock installation lock: {exc}"
            ) from exc
        return InstallationLock(descriptor, path)
    except BaseException:
        os.close(descriptor)
        raise
