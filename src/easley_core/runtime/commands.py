"""Run fixed provider command arrays with bounded output and group cancellation.

The runner never invokes a shell. Callers pass one executable and its arguments
as separate strings, so metacharacters stay literal. Output is kept as a bounded
tail per stream, and a timeout or cancellation kills the process group before
the owned pipe read ends are released, so a descendant that inherited the pipe
cannot block the caller indefinitely.

The runtime orchestrator should depend on :class:`CommandRunner` and inject a
:class:`ProcessRunner` in production or a fake runner in tests.
"""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import BinaryIO, Protocol, runtime_checkable

DEFAULT_OUTPUT_LIMIT = 256 * 1024
DEFAULT_KILL_GRACE = 2.0
_READ_CHUNK = 64 * 1024
_POLL_INTERVAL = 0.05
_REAP_TIMEOUT = 5.0


@dataclass(frozen=True, slots=True)
class CommandResult:
    """One completed provider command with bounded output tails."""

    argv: tuple[str, ...]
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""
    truncated: bool = False
    timed_out: bool = False
    cancelled: bool = False

    @property
    def ok(self) -> bool:
        """Report a clean exit without a timeout or cancellation."""
        return self.returncode == 0 and not self.timed_out and not self.cancelled

    def check(self, prefix: str = "provider command") -> CommandResult:
        """Return this result or raise :class:`CommandFailure`."""
        if not self.ok:
            raise CommandFailure(prefix, self)
        return self


class CommandFailure(RuntimeError):
    """A provider command failed, timed out or was cancelled."""

    def __init__(self, prefix: str, result: CommandResult) -> None:
        if result.timed_out:
            reason = "timed out"
        elif result.cancelled:
            reason = "was cancelled"
        else:
            reason = f"exited with status {result.returncode}"
        super().__init__(f"{prefix}: command {reason}")
        self.result = result


class CommandStartError(RuntimeError):
    """A provider command could not be started."""

    def __init__(self, argv: tuple[str, ...], cause: BaseException) -> None:
        super().__init__(f"could not start {argv[0]!r}: {type(cause).__name__}")
        self.argv = argv
        self.cause = cause


class CommandWriteError(RuntimeError):
    """A stream destination failed while provider output was being written."""

    def __init__(self, argv: tuple[str, ...], cause: BaseException) -> None:
        super().__init__(f"provider output writer failed: {type(cause).__name__}")
        self.argv = argv
        self.cause = cause


class TailBuffer:
    """Keep the most recent bytes up to a fixed limit."""

    __slots__ = ("_limit", "_data", "_truncated")

    def __init__(self, limit: int = DEFAULT_OUTPUT_LIMIT) -> None:
        if limit <= 0:
            raise ValueError("output limit must be positive")
        self._limit = limit
        self._data = bytearray()
        self._truncated = False

    def write(self, chunk: bytes) -> None:
        if not chunk:
            return
        limit = self._limit
        if len(chunk) >= limit:
            self._truncated = self._truncated or len(chunk) > limit or bool(self._data)
            self._data = bytearray(chunk[-limit:])
            return
        overflow = len(self._data) + len(chunk) - limit
        if overflow > 0:
            self._truncated = True
            del self._data[:overflow]
        self._data.extend(chunk)

    @property
    def truncated(self) -> bool:
        return self._truncated

    def bytes(self) -> bytes:
        return bytes(self._data)


@runtime_checkable
class CommandRunner(Protocol):
    """Execute provider commands without a shell.

    ``argv`` must be a non-empty sequence of strings. Implementations keep
    stdout and stderr bounded, honor ``timeout`` and ``cancel``, and return a
    :class:`CommandResult` for ordinary exits. Fake runners used in tests
    implement the same surface.
    """

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
        stdin: bytes | None = None,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        output_limit: int = DEFAULT_OUTPUT_LIMIT,
    ) -> CommandResult: ...

    def stream(
        self,
        argv: Sequence[str],
        *,
        stdout: BinaryIO | None = None,
        stderr: BinaryIO | None = None,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
        stdin: bytes | None = None,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        output_limit: int = DEFAULT_OUTPUT_LIMIT,
    ) -> CommandResult: ...


class ProcessRunner:
    """Run fixed argument arrays in a fresh process group.

    ``kill_grace`` bounds how long the reader threads may drain an inherited
    pipe after the command exits or is killed. Set ``cancel`` to stop a running
    command cooperatively; ``timeout`` applies from process start.
    """

    def __init__(self, *, kill_grace: float = DEFAULT_KILL_GRACE) -> None:
        if kill_grace < 0:
            raise ValueError("kill grace must not be negative")
        self._kill_grace = kill_grace

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
        stdin: bytes | None = None,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        output_limit: int = DEFAULT_OUTPUT_LIMIT,
    ) -> CommandResult:
        """Run one command and return its bounded stdout and stderr tails."""
        stdout, stderr = TailBuffer(output_limit), TailBuffer(output_limit)
        return self._execute(
            _arguments(argv),
            stdout=None,
            stderr=None,
            tails=(stdout, stderr),
            timeout=timeout,
            cancel=cancel,
            stdin=stdin,
            cwd=cwd,
            env=env,
        )

    def stream(
        self,
        argv: Sequence[str],
        *,
        stdout: BinaryIO | None = None,
        stderr: BinaryIO | None = None,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
        stdin: bytes | None = None,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        output_limit: int = DEFAULT_OUTPUT_LIMIT,
    ) -> CommandResult:
        """Stream output to binary writers while retaining bounded tails."""
        out_tail, err_tail = TailBuffer(output_limit), TailBuffer(output_limit)
        return self._execute(
            _arguments(argv),
            stdout=stdout,
            stderr=stderr,
            tails=(out_tail, err_tail),
            timeout=timeout,
            cancel=cancel,
            stdin=stdin,
            cwd=cwd,
            env=env,
        )

    def _execute(
        self,
        argv: tuple[str, ...],
        *,
        stdout: BinaryIO | None,
        stderr: BinaryIO | None,
        tails: tuple[TailBuffer, TailBuffer],
        timeout: float | None,
        cancel: threading.Event | None,
        stdin: bytes | None,
        cwd: str | os.PathLike[str] | None,
        env: Mapping[str, str] | None,
    ) -> CommandResult:
        _validate_timeout(timeout)
        process, out_fd, err_fd = _spawn(argv, stdin=stdin, cwd=cwd, env=env)
        stop = threading.Event()
        write_error: list[Exception] = []
        lock = threading.Lock()

        def destination(sink: BinaryIO | None, tail: TailBuffer):
            def write(chunk: bytes) -> None:
                with lock:
                    if sink is not None:
                        sink.write(chunk)
                    tail.write(chunk)

            return write

        threads = (
            threading.Thread(
                target=_pump,
                args=(
                    out_fd,
                    destination(stdout, tails[0]),
                    stop,
                    write_error,
                    self._kill_grace,
                ),
                name="easley-provider-stdout",
                daemon=True,
            ),
            threading.Thread(
                target=_pump,
                args=(
                    err_fd,
                    destination(stderr, tails[1]),
                    stop,
                    write_error,
                    self._kill_grace,
                ),
                name="easley-provider-stderr",
                daemon=True,
            ),
        )
        for thread in threads:
            thread.start()

        timed_out = cancelled = False
        deadline = None if timeout is None else time.monotonic() + timeout
        try:
            while True:
                if write_error:
                    break
                if cancel is not None and cancel.is_set():
                    cancelled = True
                    break
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break
                    wait = min(remaining, _POLL_INTERVAL)
                else:
                    wait = _POLL_INTERVAL
                try:
                    process.wait(timeout=wait)
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                _kill_group(process)
            stop.set()
            _reap(process)
            _join(threads, out_fd, err_fd, self._kill_grace)

        if write_error:
            raise CommandWriteError(argv, write_error[0]) from write_error[0]
        return CommandResult(
            argv=argv,
            returncode=process.returncode if process.returncode is not None else -1,
            stdout=tails[0].bytes(),
            stderr=tails[1].bytes(),
            truncated=tails[0].truncated or tails[1].truncated,
            timed_out=timed_out,
            cancelled=cancelled,
        )


def _arguments(argv: Sequence[str]) -> tuple[str, ...]:
    if isinstance(argv, (str, bytes)):
        raise TypeError("argv must be a sequence of strings, not one string")
    values = tuple(argv)
    if not values:
        raise ValueError("argv must not be empty")
    for value in values:
        if not isinstance(value, str):
            raise TypeError("argv entries must be strings")
        if "\x00" in value:
            raise ValueError("argv entries must not contain NUL")
    return values


def _validate_timeout(timeout: float | None) -> None:
    if timeout is not None and timeout < 0:
        raise ValueError("timeout must not be negative")


def _spawn(
    argv: tuple[str, ...],
    *,
    stdin: bytes | None,
    cwd: str | os.PathLike[str] | None,
    env: Mapping[str, str] | None,
) -> tuple[subprocess.Popen[bytes], int, int]:
    out_read, out_write = os.pipe()
    err_read, err_write = os.pipe()
    stdin_file: BinaryIO | None = None
    try:
        if stdin is None:
            handle: int | BinaryIO = subprocess.DEVNULL
        else:
            stdin_file = tempfile.TemporaryFile()
            stdin_file.write(stdin)
            stdin_file.seek(0)
            handle = stdin_file
        try:
            process = subprocess.Popen(
                argv,
                stdin=handle,
                stdout=out_write,
                stderr=err_write,
                shell=False,
                close_fds=True,
                cwd=cwd,
                env=None if env is None else dict(env),
                start_new_session=os.name == "posix",
            )
        except Exception as exc:
            raise CommandStartError(argv, exc) from exc
        finally:
            os.close(out_write)
            os.close(err_write)
            if stdin_file is not None:
                stdin_file.close()
    except BaseException:
        os.close(out_read)
        os.close(err_read)
        raise
    return process, out_read, err_read


def _pump(
    fd: int,
    write,
    stop: threading.Event,
    failure: list[Exception],
    grace: float,
) -> None:
    """Read one pipe until EOF or the post-stop drain deadline."""
    grace_end: float | None = None
    selector = selectors.DefaultSelector()
    selector.register(fd, selectors.EVENT_READ)
    try:
        while True:
            if stop.is_set():
                now = time.monotonic()
                if grace_end is None:
                    grace_end = now + grace
                elif now >= grace_end:
                    return
            if not selector.select(_POLL_INTERVAL):
                continue
            chunk = os.read(fd, _READ_CHUNK)
            if not chunk:
                return
            try:
                write(chunk)
            except Exception as exc:
                failure.append(exc)
                stop.set()
                return
    except OSError:
        return
    finally:
        selector.close()
        try:
            os.close(fd)
        except OSError:
            pass


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        process.kill()
    except ProcessLookupError:
        pass


def _reap(process: subprocess.Popen[bytes]) -> None:
    try:
        process.wait(timeout=_REAP_TIMEOUT)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        process.wait()


def _join(
    threads: tuple[threading.Thread, threading.Thread],
    out_fd: int,
    err_fd: int,
    grace: float,
) -> None:
    timeout = grace + _REAP_TIMEOUT
    for thread in threads:
        thread.join(timeout=timeout)
    for thread, fd in zip(threads, (out_fd, err_fd), strict=True):
        if thread.is_alive():
            try:
                os.close(fd)
            except OSError:
                pass
            thread.join(timeout=_REAP_TIMEOUT)


__all__ = [
    "CommandFailure",
    "CommandResult",
    "CommandRunner",
    "CommandStartError",
    "CommandWriteError",
    "DEFAULT_KILL_GRACE",
    "DEFAULT_OUTPUT_LIMIT",
    "ProcessRunner",
    "TailBuffer",
]
