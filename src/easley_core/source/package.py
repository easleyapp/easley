"""Deterministic packaging of a stored directory as a Docker build context."""

from __future__ import annotations

import gzip
import io
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .manifest import MANIFEST_NAME, Manifest, ManifestError, parse as parse_manifest
from .validate import (
    DOCKERFILE_PATH,
    File,
    _provider_managed_error,
    _provider_managed_path,
    digest_files,
    has_private_key_header,
    is_binary_path,
    is_credential_path,
)

PACK_MAX_FILES = 5000
PACK_MAX_FILE_BYTES = 2 << 20
PACK_MAX_TOTAL_BYTES = 64 << 20

_EXCLUDED_DIRS = frozenset(
    {".git", "node_modules", ".cache", "__pycache__", ".venv", "vendor"}
)
_EXCLUDED_FILES = frozenset({".env", ".DS_Store"})
_EXCLUDED_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".log")


class PackError(ValueError):
    """A directory cannot be packaged as an app build context."""


@dataclass(frozen=True, slots=True)
class PackedFile:
    """One included file in a packaged source directory."""

    path: str
    size: int


@dataclass(frozen=True, slots=True)
class Package:
    """Validated directory snapshot: manifest, sorted inventory, total and digest."""

    manifest: Manifest
    files: tuple[PackedFile, ...]
    total_bytes: int
    digest: str

    def write_tar(self, directory: str | Path, writer: BinaryIO) -> None:
        """Write the packaged source as a deterministic tar archive."""
        with tarfile.open(
            fileobj=writer,
            mode="w",
            format=tarfile.PAX_FORMAT,
            encoding="utf-8",
            errors="strict",
        ) as archive:
            self._write_entries(directory, archive)

    def write_tar_gz(self, directory: str | Path, writer: BinaryIO) -> None:
        """Write the packaged source as a deterministic gzip-compressed tar archive."""
        with gzip.GzipFile(
            filename="",
            fileobj=writer,
            mode="wb",
            compresslevel=6,
            mtime=0,
        ) as compressed:
            with tarfile.open(
                fileobj=compressed,
                mode="w",
                format=tarfile.PAX_FORMAT,
                encoding="utf-8",
                errors="strict",
            ) as archive:
                self._write_entries(directory, archive)

    def tar_bytes(self, directory: str | Path) -> bytes:
        """Return the deterministic tar archive as bytes."""
        buffer = io.BytesIO()
        self.write_tar(directory, buffer)
        return buffer.getvalue()

    def tar_gz_bytes(self, directory: str | Path) -> bytes:
        """Return the deterministic gzip-compressed archive as bytes."""
        buffer = io.BytesIO()
        self.write_tar_gz(directory, buffer)
        return buffer.getvalue()

    def _write_entries(self, directory: str | Path, archive: tarfile.TarFile) -> None:
        root = Path(directory)
        for item in self.files:
            data = _source_file_path(root, item.path).read_bytes()
            info = tarfile.TarInfo(item.path)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            archive.addfile(info, io.BytesIO(data))


def _source_file_path(root: Path, path: str) -> Path:
    return root.joinpath(*path.split("/"))


def pack(directory: str | Path) -> Package:
    """Validate and package a stored directory without mutating it."""
    root = Path(directory)
    files: list[tuple[str, bytes]] = []
    total = 0

    def walk(current: Path, relative: str) -> None:
        nonlocal total
        try:
            with os.scandir(current) as scanner:
                entries = sorted(scanner, key=lambda entry: entry.name)
        except OSError as exc:
            raise PackError(str(exc)) from exc
        for entry in entries:
            name = entry.name
            child_relative = f"{relative}/{name}" if relative else name
            if entry.is_symlink():
                raise PackError(f"symlinks are not allowed: {child_relative}")
            if entry.is_dir(follow_symlinks=False):
                if relative == "" and name == "data":
                    continue
                if name in _EXCLUDED_DIRS or is_credential_path(child_relative, directory=True):
                    continue
                walk(Path(entry.path), child_relative)
                continue
            if is_credential_path(child_relative) or name in _EXCLUDED_FILES or any(
                name.endswith(suffix) for suffix in _EXCLUDED_SUFFIXES
            ):
                continue
            if not entry.is_file(follow_symlinks=False):
                raise PackError(f"unsupported file type: {child_relative}")
            info = entry.stat(follow_symlinks=False)
            if info.st_size > PACK_MAX_FILE_BYTES:
                raise PackError(
                    f"file {child_relative} exceeds the "
                    f"{PACK_MAX_FILE_BYTES} byte limit"
                )
            try:
                data = Path(entry.path).read_bytes()
            except OSError as exc:
                raise PackError(str(exc)) from exc
            if len(data) > PACK_MAX_FILE_BYTES:
                raise PackError(
                    f"file {child_relative} exceeds the "
                    f"{PACK_MAX_FILE_BYTES} byte limit"
                )
            if has_private_key_header(data):
                continue
            files.append((child_relative, data))
            total += len(data)
            if len(files) > PACK_MAX_FILES:
                raise PackError(
                    f"project exceeds the {PACK_MAX_FILES} file limit"
                )
            if total > PACK_MAX_TOTAL_BYTES:
                raise PackError(
                    f"project exceeds the {PACK_MAX_TOTAL_BYTES} byte limit"
                )

    walk(root, "")
    files.sort(key=lambda item: item[0])

    manifest = _resolve_manifest(files)
    inventory = tuple(
        PackedFile(path=path, size=len(data)) for path, data in files
    )
    validated = tuple(
        File(path=path, content=data, binary=is_binary_path(path))
        for path, data in files
    )
    return Package(
        manifest=manifest,
        files=inventory,
        total_bytes=total,
        digest=digest_files(validated),
    )


def _resolve_manifest(files: list[tuple[str, bytes]]) -> Manifest:
    for path, _ in files:
        managed = _provider_managed_path(path)
        if managed is not None:
            raise PackError(_provider_managed_error(managed))
    by_path = {path: data for path, data in files}
    if DOCKERFILE_PATH not in by_path:
        raise PackError("A project must include a Dockerfile at its root.")
    if MANIFEST_NAME not in by_path:
        return Manifest()
    try:
        return parse_manifest(by_path[MANIFEST_NAME])
    except ManifestError as exc:
        raise PackError(f"Invalid {MANIFEST_NAME}: {exc}") from exc
