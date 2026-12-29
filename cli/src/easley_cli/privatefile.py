"""Private, atomically replaced CLI files and cross-process locks.

Writes sync the file before replacement and its directory afterward.
Lock files are permanent so a waiter cannot acquire an unlinked inode.
"""

from __future__ import annotations

import os
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

try:  # POSIX is the supported server and client platform.
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

try:  # pragma: no cover - Windows fallback
    import msvcrt
except ImportError:
    msvcrt = None  # type: ignore[assignment]


LOCK_TIMEOUT = 10.0
LOCK_POLL = 0.020

_path_semaphores: dict[str, threading.Lock] = {}
_semaphore_guard = threading.Lock()


def default_dir() -> Path:
    """Return the CLI configuration directory.

    ``EASLEY_CLI_CONFIG_DIR`` overrides ``$XDG_CONFIG_HOME/easley-cli`` or
    ``~/.config/easley-cli``. Relative overrides resolve from the working
    directory.
    """
    override = os.environ.get("EASLEY_CLI_CONFIG_DIR", "")
    if override:
        return Path(os.path.abspath(override))
    base = os.environ.get("XDG_CONFIG_HOME", "")
    if base:
        root = Path(base)
    else:
        root = Path.home() / ".config"
    return root / "easley-cli"


def read_private(path: Path) -> bytes:
    return path.read_bytes()


def _ensure_dir(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)


def _sync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_private(path: Path, data: bytes) -> None:
    """Replace ``path`` with private bytes atomically."""
    directory = path.parent
    _ensure_dir(directory)
    fd, name = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    temporary = Path(name)
    try:
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=True) as handle:
                fd = -1
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        _sync_dir(directory)
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def _semaphore(path: str) -> threading.Lock:
    with _semaphore_guard:
        return _path_semaphores.setdefault(path, threading.Lock())


@contextmanager
def lock(path: Path, *, timeout: float = LOCK_TIMEOUT) -> Iterator[None]:
    """Hold the permanent private-file lock for ``path`` across threads/processes."""
    lock_path = Path(str(path) + ".lock")
    _ensure_dir(lock_path.parent)
    semaphore = _semaphore(str(lock_path.resolve()))
    deadline = time.monotonic() + timeout
    if not semaphore.acquire(timeout=timeout):
        raise TimeoutError("timed out waiting for the private file lock")
    handle = None
    try:
        handle = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        os.fchmod(handle, 0o600)
        while True:
            try:
                if fcntl is not None:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                elif msvcrt is not None:  # pragma: no cover - Windows fallback
                    msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)
                break
            except (BlockingIOError, OSError):
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        "timed out waiting for the private file lock"
                    ) from None
                time.sleep(LOCK_POLL)
        yield
    finally:
        if handle is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(handle, fcntl.LOCK_UN)
                elif msvcrt is not None:  # pragma: no cover
                    msvcrt.locking(handle, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(handle)
        semaphore.release()
