"""Check disk and app data usage without enforcing storage limits."""

import fcntl
import json
import os
import re
import subprocess
from collections.abc import Callable
from pathlib import Path
from tempfile import NamedTemporaryFile

DEFAULT_STATE_DIR = "/var/lib/easley-capacity-alerts"
GIB = 1 << 30
DISK_WARNING = 60 * GIB
DISK_CRITICAL = 40 * GIB
APP_DATA_WARNING = 2 * GIB
_APP_ID = re.compile(r"app_[0-9a-f]{32}")


class CapacityAlertError(Exception):
    """The capacity alert checkpoint could not be read."""


def measure(
    filesystem: Path, data_dir: Path
) -> tuple[int, dict[str, tuple[int, str]]]:
    """Return available bytes and active notices for the storage being watched."""
    stats = os.statvfs(filesystem)
    available = stats.f_bavail * stats.f_frsize
    notices: dict[str, tuple[int, str]] = {}
    if available <= DISK_CRITICAL:
        notices["disk"] = (2, f"Critical disk space: {available / GIB:.1f} GiB free (40 GiB threshold).")
    elif available <= DISK_WARNING:
        notices["disk"] = (1, f"Low disk space: {available / GIB:.1f} GiB free (60 GiB threshold).")

    try:
        app_dirs = sorted(
            directory for directory in data_dir.iterdir()
            if _APP_ID.fullmatch(directory.name)
            and not directory.is_symlink()
            and directory.is_dir()
        )
        if not app_dirs:
            return available, notices
        result = subprocess.run(
            ["du", "-x", "-s", "-B1", "-0", "--", *app_dirs],
            capture_output=True,
            check=True,
            timeout=45,
        )
    except (OSError, subprocess.SubprocessError):
        notices["app-data-check"] = (1, "Could not measure persistent app storage.")
        return available, notices
    for entry in result.stdout.split(b"\0"):
        if not entry:
            continue
        size, path = entry.split(b"\t", 1)
        used = int(size)
        if used >= APP_DATA_WARNING:
            app_id = Path(os.fsdecode(path)).name
            notices[app_id] = (1, f"{app_id}: {used / GIB:.1f} GiB of app data (2 GiB threshold).")
    return available, notices


def deliver(
    state_dir: Path,
    notices: dict[str, tuple[int, str]],
    send: Callable[[str], None],
) -> None:
    """Send new or escalated notices and record their levels after confirmation."""
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_path = state_dir / "levels.json"
    with (state_dir / "lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            previous = json.loads(state_path.read_bytes())
        except FileNotFoundError:
            previous = {}
        except (ValueError, RecursionError):
            raise CapacityAlertError("invalid capacity alert checkpoint") from None
        if not isinstance(previous, dict) or any(
            type(level) is not int or level not in (1, 2)
            for level in previous.values()
        ):
            raise CapacityAlertError("invalid capacity alert checkpoint")

        current = {key: level for key, (level, _) in notices.items()}
        if current == previous:
            return
        new = [
            message for key, (level, message) in notices.items()
            if level > previous.get(key, 0)
        ]
        if new:
            text = "Easley capacity alert\n" + "\n".join(new[:30])
            if len(new) > 30:
                text += f"\n{len(new) - 30} more; run easley capacity-alerts -check."
            send(text)
        temporary = NamedTemporaryFile(dir=state_dir, delete=False)
        try:
            with temporary:
                temporary.write(json.dumps(current).encode("utf-8"))
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(temporary.name, state_path)
        finally:
            Path(temporary.name).unlink(missing_ok=True)
