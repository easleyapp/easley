#!/usr/bin/env python3
"""Keep three completed local Easley snapshots, including a pinned backup."""

import argparse
import fcntl
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path

SNAPSHOT_NAME = re.compile(r"easley-backup-[0-9]{8}T[0-9]{6}Z")
SNAPSHOT_FILES = {"database.sqlite", "manifest.json"}
STORAGE_DIRS = ("sources", "data")
MAX_MANIFEST_BYTES = 64 << 10
KEEP = 3


def is_snapshot(path: Path) -> bool:
    """Recognize an ordinary completed snapshot, without provider configuration."""
    info = path.lstat()
    if (
        not SNAPSHOT_NAME.fullmatch(path.name)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        return False
    entries = {entry.name: entry for entry in path.iterdir()}
    if not SNAPSHOT_FILES <= entries.keys() <= SNAPSHOT_FILES.union(STORAGE_DIRS):
        return False
    if any(entry.is_symlink() for entry in entries.values()):
        return False
    if any(not entries[name].is_file() or not entries[name].stat().st_size for name in SNAPSHOT_FILES):
        return False
    with entries["manifest.json"].open("rb") as handle:
        raw = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        return False
    try:
        manifest = json.loads(raw)
    except (ValueError, RecursionError):
        return False
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("format")) is not int
        or manifest["format"] != 2
        or manifest.get("provider_config_included") is not False
        or not isinstance(sources := manifest.get("sources"), dict)
    ):
        return False
    for name in STORAGE_DIRS:
        entry = sources.get(name)
        if not isinstance(entry, dict) or type(entry.get("present")) is not bool:
            return False
        if entry["present"]:
            if name not in entries or not entries[name].is_dir():
                return False
        elif name in entries:
            return False
    return True


def mount_targets() -> set[Path]:
    """Read mount targets from this Linux mount namespace."""
    return {
        Path(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), line.split()[4]))
        for line in Path("/proc/self/mountinfo").read_text().splitlines()
    }


def rotate(root: Path, pinned: str, *, apply: bool) -> None:
    """Review or remove only completed snapshots outside the retained set."""
    if not root.is_absolute() or root == Path("/") or root.resolve(strict=True) != root:
        raise ValueError("use an absolute backup directory without symlinks")
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("the backup directory must be private and owned by the operator")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        candidates = sorted((entry for entry in root.iterdir() if is_snapshot(entry)), reverse=True)
        protected = root / pinned
        if not SNAPSHOT_NAME.fullmatch(pinned) or protected not in candidates:
            raise ValueError("the pinned snapshot must exist as a completed local backup")
        remaining = [entry for entry in candidates if entry != protected]
        keep = [protected, *remaining[: KEEP - 1]]
        old = remaining[KEEP - 1 :]
        mounts = mount_targets()
        if any(target.is_relative_to(entry) for target in mounts for entry in old):
            raise ValueError("an older snapshot contains a mount; review before rotating")
        for entry in keep:
            print(f"Keep {entry.name}", flush=True)
        for entry in old:
            if apply:
                shutil.rmtree(entry)
                print(f"Removed {entry.name}", flush=True)
            else:
                print(f"Would remove {entry.name}", flush=True)
        print(f"{len(keep)} retained; {len(old)} {'removed' if apply else 'eligible for removal'}.")
    finally:
        os.close(descriptor)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-out", type=Path, required=True, help="private local backup directory")
    parser.add_argument("-pin", required=True, help="name of a restore-tested snapshot to keep")
    parser.add_argument("-apply", action="store_true", help="remove old snapshots after review")
    args = parser.parse_args()
    try:
        rotate(args.out, args.pin, apply=args.apply)
    except (OSError, ValueError) as error:
        print(f"backup rotation: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
