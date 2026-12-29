"""Back up and restore an Easley installation.

The database is copied with SQLite's online backup API, which gives a
transactionally consistent snapshot even while the service is running. App
snapshots and app data are copied under the same cross-process runtime and
source locks a deploy or delete takes, and every copied source tree is checked
against the immutable revision digest before the manifest is written.

A format 2 backup holds ``database.sqlite``, ``manifest.json``, copied
``sources`` snapshots with native Git history, and copied ``data`` roots. It does
not contain Dokku configuration, staged submission bytes or provider images.
Restore reads that layout, refuses a different format and replaces only the
configured database and the two storage roots after every preflight check has
passed.

The functions here never load an environment file, parse flags or print command
output. The operator entry point owns those concerns.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import subprocess
import threading
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Config
from ..source import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    File,
    digest_files,
    gitstore,
    locks,
)
from ..store.models import App, AppRevision
from ..store.readonly import InvalidStore, open_readonly
from . import installation_lock

BACKUP_FORMAT = 2
"""The only backup manifest format this build reads or writes."""

MANIFEST_TABLES = (
    "workspaces",
    "users",
    "apps",
    "app_revisions",
    "app_operations",
    "submission_operations",
    "signup_requests",
    "signup_setups",
    "password_reset_requests",
    "custom_domain_groups",
    "custom_domains",
    "custom_domain_add_receipts",
    "custom_domain_app_setups",
    "custom_domain_connections",
    "workspace_policies",
    "invite_metadata",
    "invite_proofs",
    "workspace_admin_events",
    "removed_members",
    "oauth_api_handoffs",
    "oauth_api_access_links",
    "oauth_api_app_key_links",
    "directory_entries",
    "help_desk_tickets",
    "help_desk_entries",
    "crm_deals",
)

LOCK_TIMEOUT = 300.0
"""Seconds to wait for one app's runtime and source locks."""

MAX_EXPORT_PACK_BYTES = 8 << 30
"""Largest Git pack accepted while exporting one app's history."""

DATABASE_TIMEOUT = 1800.0
"""Seconds an online database copy may wait for a writer or lock."""

_EXPORT_TIMEOUT = gitstore.DEFAULT_EXPORT_TIMEOUT
_STDERR_LIMIT = 32 << 10


class BackupError(Exception):
    """A backup or restore request is unsafe, incomplete or unusable."""


@dataclass(frozen=True, slots=True)
class BackupResult:
    """One completed backup directory and its total regular-file bytes."""

    directory: Path
    bytes: int


@dataclass(frozen=True, slots=True)
class RestoreResult:
    """The database and storage roots replaced by one restore."""

    database: Path
    roots: tuple[Path, ...]
    warning: str = (
        "restore locks this installation while it runs; older Easley binaries, "
        "app containers and external writers still require an operator-managed "
        "stop and write freeze."
    )


@dataclass(frozen=True, slots=True)
class _SourceDir:
    name: str
    path: Path


def backup(config: Config, out: str | os.PathLike[str]) -> BackupResult:
    """Write one new timestamped backup directory under ``out``.

    The backup holds a shared installation lock so it remains available while
    Easley serves and is excluded by destructive offline maintenance. The
    output directory may be created, but the timestamped backup directory must
    not already exist. A refused or failed backup removes its own partial
    directory and leaves the output directory otherwise unchanged.
    """
    if not os.fspath(out).strip():
        raise BackupError("backup: output directory is required")
    output = Path(out)
    roots = _configured_source_dirs(config)
    for root in roots:
        if _overlapping_paths(output, root.path):
            raise BackupError(
                f"backup: output directory overlaps live {root.name} storage"
            )
    with _lock_installation(config, exclusive=False, action="backup"):
        try:
            output.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            raise BackupError(f"backup: create output directory: {exc}") from exc

        name = "easley-backup-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        directory = output / name
        try:
            directory.mkdir(mode=0o700)
        except OSError as exc:
            raise BackupError(f"backup: create backup directory: {exc}") from exc

        complete = False
        try:
            total = _write_backup(config, roots, directory)
            complete = True
        finally:
            if not complete:
                shutil.rmtree(directory, ignore_errors=True)
        return BackupResult(directory=directory, bytes=total)


def restore(
    config: Config,
    source: str | os.PathLike[str],
    *,
    force: bool = False,
) -> RestoreResult:
    """Replace the configured database and storage roots from a format 2 backup.

    Every manifest, database, destination, source-tree and history check runs
    under an exclusive installation lock before the first write. Older serving
    binaries, app containers and external writers still require an
    operator-managed stop and write freeze; the caller obtains explicit
    confirmation before calling this function.
    """
    try:
        backup_dir = installation_lock.physical_path(source)
        destination = _restore_destination(config, backup_dir)
    except (installation_lock.InstallationLockError, OSError) as exc:
        raise BackupError(f"restore: {exc}") from exc
    with _lock_installation(destination, exclusive=True, action="restore"):
        try:
            if _restore_destination(config, backup_dir) != destination:
                raise BackupError("restore: storage paths changed while acquiring the lock")
        except (installation_lock.InstallationLockError, OSError) as exc:
            raise BackupError(f"restore: {exc}") from exc
        backup_db = backup_dir / "database.sqlite"
        manifest_path = backup_dir / "manifest.json"
        _require_regular_file(backup_db, "backup database")
        _require_regular_file(manifest_path, "backup manifest")

        manifest = _read_manifest(manifest_path)
        format_value = manifest.get("format")
        if type(format_value) is not int or format_value != BACKUP_FORMAT:
            raise BackupError(
                "restore: unsupported manifest format "
                f"{format_value} (this build restores format {BACKUP_FORMAT} backups)"
            )
        sources = manifest.get("sources", {})
        if not isinstance(sources, dict):
            raise BackupError("restore: parse manifest: sources must be an object")

        try:
            with open_readonly(backup_db) as snapshot:
                return _restore_from_snapshot(
                    destination, backup_dir, backup_db, snapshot, sources, force
                )
        except InvalidStore as exc:
            raise BackupError(f"restore: validate backup database: {exc}") from exc
        except OSError as exc:
            raise BackupError(f"restore: {exc}") from exc


def _write_backup(config: Config, roots: list[_SourceDir], directory: Path) -> int:
    database = directory / "database.sqlite"
    try:
        _copy_database(Path(config.db_path), database)
    except (OSError, sqlite3.Error) as exc:
        raise BackupError(f"backup: copy database: {exc}") from exc
    try:
        with open_readonly(database) as snapshot:
            connection = snapshot.connection()
            tables = int(
                connection.exec_driver_sql(
                    "SELECT count(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                ).scalar_one()
            )
            rows = {
                table: int(
                    connection.exec_driver_sql(
                        f'SELECT count(*) FROM "{table}"'
                    ).scalar_one()
                )
                for table in sorted(MANIFEST_TABLES)
            }
            apps = list(
                snapshot.scalars(
                    select(App)
                    .where(App.deleted_at.is_(None))
                    .order_by(App.workspace_id, App.name)
                )
            )
            _copy_app_storage(config, snapshot, apps, directory)
    except InvalidStore as exc:
        raise BackupError(f"backup: verify database copy: {exc}") from exc

    sources: dict[str, dict[str, object]] = {
        root.name: {"path": str(root.path)} for root in roots
    }
    for root in roots:
        entry = sources[root.name]
        copied = directory / root.name
        if _is_real_directory(copied):
            entry["present"] = True
            entry["files"], entry["bytes"] = _tree_stats(copied)
        else:
            entry["present"] = False
            entry["files"] = 0
            entry["bytes"] = 0

    manifest = {
        "format": BACKUP_FORMAT,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "database": {"file": "database.sqlite", "tables": tables, "rows": rows},
        "sources": {
            name: {
                "path": sources[name]["path"],
                "present": sources[name]["present"],
                "files": sources[name]["files"],
                "bytes": sources[name]["bytes"],
            }
            for name in sorted(sources)
        },
        "provider_config_included": False,
        "app_data_quiesced": False,
    }
    try:
        data = (
            json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
            + b"\n"
        )
        total = _tree_bytes(directory) + len(data)
        temporary = directory / ".manifest.json.tmp"
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        os.replace(temporary, directory / "manifest.json")
    except OSError as exc:
        raise BackupError(f"backup: write manifest: {exc}") from exc

    return total


def _copy_app_storage(
    config: Config,
    snapshot: Session,
    apps: list[App],
    directory: Path,
) -> None:
    manager = _lock_manager(config)
    for app in apps:
        try:
            held = _acquire_app_locks(manager, [app.id])
        except locks.LockError as exc:
            raise BackupError(f"backup: acquire app locks: {exc}") from exc
        try:
            _copy_one_app(config, snapshot, app, directory)
        except BackupError as exc:
            raise BackupError(f"backup: app {app.id}: {exc}") from exc
        finally:
            held.release()


def _copy_one_app(
    config: Config,
    snapshot: Session,
    app: App,
    directory: Path,
) -> None:
    try:
        revisions = list(
            snapshot.scalars(
                select(AppRevision)
                .where(AppRevision.app_id == app.id)
                .order_by(AppRevision.version)
            )
        )
        history_head = ""
        for revision in revisions:
            version = revision.version
            if revision.source_state == "cleaned":
                continue
            source_path = _source_snapshot_dir(
                Path(config.sources_dir), app.id, revision.snapshot_ref
            )
            if not _is_real_directory(source_path):
                raise BackupError(
                    f"source revision {version} is unavailable on disk"
                )
            destination = _source_snapshot_dir(
                directory / "sources", app.id, revision.snapshot_ref
            )
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _copy_tree(source_path, destination)
            _verify_source_snapshot(destination, revision)
            if revision.git_commit:
                history_head = revision.git_commit

        if history_head:
            history = gitstore.Store(config.sources_dir)
            _export_history(
                history, app.id, history_head, directory / "sources"
            )
            _verify_app_history(snapshot, directory / "sources", app)

        if not _valid_storage_ref(app.id):
            raise BackupError("app has an invalid storage identity")
        data_dir = Path(config.data_dir) / app.id
        try:
            info = os.lstat(data_dir)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise BackupError(f"inspect app data: {exc}") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise BackupError(f"app data {data_dir} is not a directory")
        destination = directory / "data" / app.id
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _copy_tree(data_dir, destination)
    except (OSError, gitstore.GitStoreError, BackupError) as exc:
        if isinstance(exc, BackupError):
            raise
        raise BackupError(f"backup: app {app.id}: {exc}") from exc


def _restore_destination(config: Config, backup_dir: Path) -> Config:
    database = installation_lock.offline_path(
        config.db_path, "database path", directory=False
    )
    roots = {
        name: installation_lock.offline_path(value, f"{name} directory", directory=True)
        for name, value in (
            ("sources", config.sources_dir),
            ("data", config.data_dir),
            ("submissions", config.submissions_dir),
        )
    }
    paths = [database]
    for suffix in ("-wal", "-shm"):
        paths.append(installation_lock.offline_path(
            str(database) + suffix, "database sidecar", directory=False
        ))
    paths.extend(roots.values())
    for index, path in enumerate(paths):
        if installation_lock.overlaps(backup_dir, path):
            raise BackupError(f"restore: destination {path} overlaps the backup directory")
        for other in paths[:index]:
            if installation_lock.overlaps(other, path):
                raise BackupError(f"restore: destination paths overlap: {other} and {path}")
    return replace(
        config, db_path=str(database), sources_dir=str(roots["sources"]),
        data_dir=str(roots["data"]), submissions_dir=str(roots["submissions"]),
    )


def _restore_from_snapshot(
    config: Config,
    backup_dir: Path,
    backup_db: Path,
    snapshot: Session,
    sources: dict[str, object],
    force: bool,
) -> RestoreResult:
    roots = _configured_source_dirs(config)
    destination_db = Path(config.db_path)
    if not force:
        for path in (destination_db, Path(f"{destination_db}-wal"), Path(f"{destination_db}-shm")):
            if _lexists(path):
                raise BackupError(
                    f"restore: destination database file {path} exists; stop "
                    "easley serve and pass -force to replace it"
                )
    for root in roots:
        _check_destination(root.path, force)
        _validate_backup_tree(backup_dir / root.name, sources.get(root.name))

    try:
        apps = list(
            snapshot.scalars(
                select(App)
                .where(App.deleted_at.is_(None))
                .order_by(App.workspace_id, App.name)
            )
        )
        for app in apps:
            _verify_app_history(snapshot, backup_dir / "sources", app)
    except BackupError as exc:
        raise BackupError(f"restore: verify backup source history: {exc}") from exc
    except (gitstore.GitStoreError, OSError) as exc:
        raise BackupError(f"restore: verify backup source history: {exc}") from exc

    manager = _lock_manager(config)
    try:
        held = _acquire_app_locks(manager, [app.id for app in apps])
    except locks.LockError as exc:
        raise BackupError(f"restore: acquire app locks: {exc}") from exc
    try:
        _restore_database(backup_db, destination_db)
        for root in roots:
            source = backup_dir / root.name
            if not _lexists(source):
                _replace_tree(None, root.path, force)
                continue
            info = os.lstat(source)
            if not stat.S_ISDIR(info.st_mode):
                raise BackupError(f"restore: backup {root.name} is not a directory")
            _replace_tree(source, root.path, force)
    finally:
        held.release()

    try:
        with open_readonly(destination_db):
            pass
    except InvalidStore as exc:
        raise BackupError(f"restore: verify restored database: {exc}") from exc
    return RestoreResult(
        database=destination_db, roots=tuple(root.path for root in roots)
    )


def _restore_database(source: Path, destination: Path) -> None:
    try:
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    except OSError as exc:
        raise BackupError(f"restore: create database directory: {exc}") from exc
    temporary = _temporary_sibling(destination)
    try:
        _copy_file(source, temporary, 0o600)
        _normalize_database(temporary)
        with open_readonly(temporary):
            pass
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(destination) + suffix)
            try:
                sidecar.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise BackupError(
                    f"restore: remove old database file: {exc}"
                ) from exc
        try:
            os.replace(temporary, destination)
        except OSError as exc:
            raise BackupError(f"restore: install database: {exc}") from exc
    except InvalidStore:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise BackupError(f"restore: copy database: {exc}") from exc
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                Path(str(temporary) + suffix).unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass


def _replace_tree(
    source: Path | None, destination: Path, force: bool
) -> None:
    _check_destination(destination, force)
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    staging = _temporary_sibling(destination)
    try:
        staging.mkdir(mode=0o700)
        if source is not None:
            _copy_tree(source, staging)
        try:
            info = os.lstat(destination)
            existing_mode = (
                stat.S_IMODE(info.st_mode) if stat.S_ISDIR(info.st_mode) else 0o755
            )
        except FileNotFoundError:
            existing_mode = 0o755
        os.chmod(staging, existing_mode)
    except (OSError, BackupError):
        shutil.rmtree(staging, ignore_errors=True)
        raise

    previous: Path | None = None
    try:
        if _lexists(destination):
            previous = _temporary_sibling(destination)
            os.rename(destination, previous)
        os.rename(staging, destination)
    except OSError as exc:
        if previous is not None and not _lexists(destination):
            try:
                os.rename(previous, destination)
            except OSError:
                pass
        shutil.rmtree(staging, ignore_errors=True)
        raise BackupError(f"restore: install {destination.name}: {exc}") from exc
    if previous is not None:
        if _is_real_directory(previous):
            shutil.rmtree(previous, ignore_errors=True)
        else:
            try:
                previous.unlink()
            except OSError:
                pass


def _copy_database(source: Path, destination: Path) -> None:
    if _lexists(destination):
        raise BackupError(f"backup target {destination} already exists")
    descriptor = os.open(
        destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    os.close(descriptor)
    source_connection = sqlite3.connect(
        f"{source.resolve().as_uri()}?mode=ro",
        uri=True,
        timeout=DATABASE_TIMEOUT,
    )
    try:
        source_connection.execute("PRAGMA query_only = ON")
        target_connection = sqlite3.connect(
            f"{destination.resolve().as_uri()}?mode=rw",
            uri=True,
            timeout=DATABASE_TIMEOUT,
        )
        try:
            source_connection.backup(target_connection)
        finally:
            target_connection.close()
    finally:
        source_connection.close()
    _normalize_database(destination)
    os.chmod(destination, 0o600)


def _normalize_database(path: Path) -> None:
    """Leave one self-contained database file with no WAL sidecars."""
    connection = sqlite3.connect(
        f"{path.resolve().as_uri()}?mode=rw",
        uri=True,
        timeout=DATABASE_TIMEOUT,
    )
    try:
        mode = connection.execute("PRAGMA journal_mode = DELETE").fetchone()
        if mode is None or str(mode[0]).lower() != "delete":
            raise BackupError("database did not leave WAL mode")
    finally:
        connection.close()
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(path) + suffix)
        try:
            sidecar.unlink()
        except FileNotFoundError:
            pass


def _copy_file(source: Path, destination: Path, mode: int) -> None:
    descriptor = os.open(
        destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode
    )
    try:
        with os.fdopen(descriptor, "wb") as output, source.open("rb") as input_file:
            shutil.copyfileobj(input_file, output, 1024 * 1024)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def _copy_tree(source: Path, destination: Path) -> tuple[int, int]:
    root = Path(os.path.abspath(source))
    if not _is_real_directory(root):
        raise BackupError(f"source {source} is not a real directory")
    try:
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise BackupError(f"create backup directory: {exc}") from exc

    files = 0
    total = 0
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            raise BackupError(f"read {current}: {exc}") from exc
        for entry in entries:
            path = Path(entry.path)
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise BackupError(f"inspect {path}: {exc}") from exc
            relative = path.relative_to(root)
            target = destination / relative
            if stat.S_ISLNK(info.st_mode):
                raise BackupError(f"refusing symbolic link {path}")
            if stat.S_ISDIR(info.st_mode):
                mode = (stat.S_IMODE(info.st_mode) & 0o777) | 0o700
                try:
                    target.mkdir(mode=mode, exist_ok=True)
                except OSError as exc:
                    raise BackupError(f"create {target}: {exc}") from exc
                stack.append(path)
                continue
            if not stat.S_ISREG(info.st_mode):
                raise BackupError(f"refusing special file {path}")
            try:
                _copy_file(path, target, stat.S_IMODE(info.st_mode) & 0o777)
            except OSError as exc:
                raise BackupError(f"copy {path}: {exc}") from exc
            files += 1
            total += info.st_size
    return files, total


def _verify_source_snapshot(root: Path, revision: AppRevision) -> None:
    inventory, total = _snapshot_inventory(root)
    if total != revision.size_bytes or digest_files(inventory) != revision.digest:
        raise BackupError(
            f"snapshot contents do not match source revision {revision.version}"
        )


def _snapshot_inventory(root: Path) -> tuple[list[File], int]:
    files: list[File] = []
    total = 0
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            raise BackupError(f"read source snapshot: {exc}") from exc
        for entry in entries:
            path = Path(entry.path)
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise BackupError(f"inspect source snapshot: {exc}") from exc
            if stat.S_ISLNK(info.st_mode):
                raise BackupError("snapshot contains a symbolic link")
            if stat.S_ISDIR(info.st_mode):
                stack.append(path)
                continue
            if not stat.S_ISREG(info.st_mode):
                raise BackupError("snapshot contains a non-regular file")
            if len(files) >= MAX_FILES or info.st_size > MAX_FILE_BYTES:
                raise BackupError("snapshot exceeds source limits")
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise BackupError(f"read source snapshot: {exc}") from exc
            total += len(data)
            if len(data) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                raise BackupError("snapshot exceeds source limits")
            files.append(
                File(path=path.relative_to(root).as_posix(), content=data)
            )
    return files, total


def _verify_app_history(
    snapshot: Session,
    sources_dir: Path,
    app: App,
) -> None:
    revisions = list(
        snapshot.scalars(
            select(AppRevision)
            .where(AppRevision.app_id == app.id)
            .order_by(AppRevision.version)
        )
    )
    history: gitstore.Store | None = None
    parent = ""
    history_head = ""
    for revision in revisions:
        version = revision.version
        if revision.source_state == "cleaned":
            if revision.git_commit:
                parent = revision.git_commit
            continue
        path = _source_snapshot_dir(sources_dir, app.id, revision.snapshot_ref)
        _verify_source_snapshot(path, revision)
        if not revision.git_commit:
            continue
        if history is None:
            history = gitstore.Store(sources_dir)
        commit, files = history.read(app.id, revision.git_commit)
        created_at = _created_at(revision.created_at)
        if (
            commit.parent != parent
            or commit.metadata.version != revision.version
            or commit.metadata.author_id != revision.author_id
            or commit.metadata.digest != revision.digest
            or commit.metadata.created_at != created_at
            or commit.metadata.restored_from_version
            != revision.restored_from_version
            or (
                revision.summary
                and commit.metadata.summary != revision.summary
            )
        ):
            raise BackupError(
                f"source history revision {version} does not match the database"
            )
        inventory = [
            File(path=item.path, content=item.content) for item in files
        ]
        size = sum(len(item.content) for item in inventory)
        if size != revision.size_bytes or digest_files(inventory) != revision.digest:
            raise BackupError(
                f"source history revision {version} has inconsistent content"
            )
        parent = revision.git_commit
        history_head = revision.git_commit
    if history is not None and history.head(app.id) != history_head:
        raise BackupError(
            "accepted source history does not match the backup database"
        )


def _created_at(value: str) -> gitstore.GitTime:
    try:
        return gitstore.GitTime.parse(value)
    except ValueError as exc:
        raise BackupError("source revision has an invalid creation time") from exc


def _export_history(
    history: gitstore.Store,
    app_id: str,
    commit: str,
    destination_root: Path,
) -> None:
    if not gitstore.valid_oid(commit):
        raise BackupError("source revision has an invalid Git commit")
    source_repo = history._read_repo(app_id)
    before = history._head(source_repo)
    if not before:
        raise BackupError("accepted history is empty")
    try:
        history._run(
            "export",
            ["merge-base", "--is-ancestor", commit, before],
            repo=source_repo,
            read_only=True,
        )
    except gitstore.CommandFailed as exc:
        if exc.returncode == 1:
            raise BackupError("commit is not in accepted history") from exc
        raise
    history._read_commit_meta(source_repo, commit)

    destination = _export_destination(destination_root, history.root)
    app_destination = destination / app_id
    created_app = False
    if _lexists(app_destination):
        if not _is_real_directory(app_destination):
            raise BackupError("app destination is not a directory")
        if os.path.samefile(Path(history.root) / app_id, app_destination):
            raise BackupError("app destination aliases live app source")
    else:
        app_destination.mkdir(mode=0o700)
        created_app = True

    destination_repo = app_destination / "history.git"
    if _lexists(destination_repo):
        raise BackupError(f"{app_id}/history.git already exists")
    pack_path = app_destination / "export.pack"
    try:
        history._create_repo(app_id, str(destination_repo))
        descriptor = os.open(
            pack_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        try:
            with os.fdopen(descriptor, "wb") as pack_file:
                _write_export_pack(history, source_repo, commit, pack_file)
        except BaseException:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise
        _install_export_pack(history, destination_repo, pack_path)
        history._run(
            "export",
            [
                "update-ref",
                "--no-deref",
                gitstore.ACCEPTED_REF,
                commit,
                gitstore.ZERO_OID,
            ],
            repo=destination_repo,
            timeout=gitstore.DEFAULT_WRITE_TIMEOUT,
        )
        _verify_export(history, app_id, destination_repo, commit)
        if history._head(source_repo) != before:
            raise BackupError("live accepted history changed during export")
    except BaseException:
        shutil.rmtree(destination_repo, ignore_errors=True)
        if created_app:
            shutil.rmtree(app_destination, ignore_errors=True)
        raise
    finally:
        try:
            pack_path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _export_destination(root: Path, source_root: str) -> Path:
    if not _lexists(root):
        raise BackupError("export destination does not exist")
    if not _is_real_directory(root):
        raise BackupError("export destination is not a private directory")
    canonical = Path(os.path.realpath(root))
    source = Path(os.path.realpath(source_root))
    if installation_lock.overlaps(source, canonical):
        raise BackupError("export destination overlaps the live source root")
    if os.path.samefile(source, canonical):
        raise BackupError("export destination aliases the live source root")
    return canonical


def _write_export_pack(
    history: gitstore.Store,
    source_repo: str,
    commit: str,
    pack_file: BinaryIO,
) -> None:
    command = _git_command(
        history, source_repo, ["pack-objects", "--stdout", "--revs"]
    )
    process = subprocess.Popen(
        command,
        cwd=history.root,
        env=history._environment(True),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None
    stderr = bytearray()
    stderr_lock = threading.Lock()

    def read_stderr() -> None:
        assert process.stderr is not None
        while True:
            chunk = process.stderr.read(65536)
            if not chunk:
                return
            with stderr_lock:
                stderr.extend(chunk)
                if len(stderr) > _STDERR_LIMIT:
                    del stderr[: len(stderr) - _STDERR_LIMIT]

    reader = threading.Thread(target=read_stderr, daemon=True)
    reader.start()
    timer = threading.Timer(_EXPORT_TIMEOUT, _kill_process_group, (process,))
    timer.start()
    total = 0
    try:
        try:
            process.stdin.write((commit + "\n").encode("ascii"))
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass
        while True:
            chunk = process.stdout.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_EXPORT_PACK_BYTES:
                raise BackupError("export pack exceeds its size limit")
            pack_file.write(chunk)
        # Git can close stdout before it exits. The export timer still bounds the wait.
        process.wait()
    except BaseException:
        _kill_process_group(process)
        process.wait()
        raise
    finally:
        timer.cancel()
        reader.join(timeout=5)
    if process.returncode != 0:
        detail = _safe_git_detail(bytes(stderr), source_repo, history.root)
        raise BackupError(
            f"copy accepted objects: exit status {process.returncode}{detail}"
        )


def _install_export_pack(
    history: gitstore.Store, destination_repo: str, pack_path: Path
) -> None:
    command = _git_command(
        history, destination_repo, ["index-pack", "--stdin"]
    )
    try:
        with pack_path.open("rb") as pack_file:
            result = subprocess.run(
                command,
                cwd=history.root,
                env=history._environment(False),
                stdin=pack_file,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=_EXPORT_TIMEOUT,
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BackupError(f"install exported objects: {exc}") from exc
    if result.returncode != 0:
        detail = _safe_git_detail(
            result.stderr[:_STDERR_LIMIT], destination_repo, history.root
        )
        raise BackupError(
            f"install exported objects: exit status {result.returncode}{detail}"
        )


def _verify_export(
    history: gitstore.Store, app_id: str, repo: str, commit: str
) -> None:
    history._validate_repo(repo, app_id)
    if history._head(repo) != commit:
        raise BackupError("exported main does not match the requested commit")
    refs = history._run(
        "export",
        ["for-each-ref", "--format=%(refname)"],
        repo=repo,
        read_only=True,
        stdout_limit=64 << 10,
    )
    lines = refs.decode("utf-8", "replace").strip().splitlines()
    if lines != [gitstore.ACCEPTED_REF]:
        raise BackupError("export contains unexpected references")
    remotes = history._run(
        "export", ["remote"], repo=repo, read_only=True
    )
    if remotes.strip():
        raise BackupError("export contains a remote")


def _git_command(
    history: gitstore.Store, repo: str | None, args: list[str]
) -> list[str]:
    command = [history.git_path]
    if repo is not None:
        command.extend(["--git-dir", repo])
    for key, value in history._config_pairs():
        command.extend(["-c", f"{key}={value}"])
    command.extend(args)
    return command


def _safe_git_detail(raw: bytes, repo: str, root: str) -> str:
    text = raw.decode("utf-8", "replace").replace(repo, "<repository>")
    text = text.replace(root, "<sources>")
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
    return f" ({text})" if text else ""


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, 9)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            process.kill()
        except OSError:
            pass


def _lock_installation(
    config: Config, *, exclusive: bool, action: str
) -> installation_lock.InstallationLock:
    roots = (
        Path(config.sources_dir),
        Path(config.data_dir),
        Path(config.submissions_dir),
    )
    try:
        return installation_lock.acquire(
            config.db_path, exclusive=exclusive, protected_roots=roots
        )
    except installation_lock.InstallationLockError as exc:
        raise BackupError(f"{action}: {exc}") from exc


def _configured_source_dirs(config: Config) -> list[_SourceDir]:
    return [
        _SourceDir("sources", Path(config.sources_dir)),
        _SourceDir("data", Path(config.data_dir)),
    ]


def _lock_manager(config: Config) -> locks.Manager:
    try:
        root = locks.root(config.submissions_dir)
    except OSError as exc:
        raise BackupError(f"resolve shared locks: {exc}") from exc
    return locks.Manager(root)


def _acquire_app_locks(
    manager: locks.Manager, app_ids: Iterable[str]
) -> _LockSet:
    keys: dict[str, str] = {}
    for app_id in app_ids:
        if not app_id:
            raise BackupError("app lock requires an app identity")
        for key in (locks.runtime_key(app_id), locks.source_key(app_id)):
            keys[manager.path(key)] = key
    paths = sorted(
        keys,
        key=lambda path: (
            locks.namespace_of(keys[path]) == locks.NAMESPACE_SOURCE,
            path,
        ),
    )
    handles: list[locks.Handle] = []
    try:
        for path in paths:
            handles.append(
                manager.acquire(keys[path], timeout=LOCK_TIMEOUT)
            )
    except BaseException:
        for handle in reversed(handles):
            handle.release()
        raise
    return _LockSet(handles)


class _LockSet:
    def __init__(self, handles: list[locks.Handle]) -> None:
        self._handles = handles

    def release(self) -> None:
        for handle in reversed(self._handles):
            handle.release()
        self._handles = []


def _source_snapshot_dir(root: Path, app_id: str, snapshot_ref: str) -> Path:
    if not _valid_storage_ref(app_id) or not _valid_storage_ref(snapshot_ref):
        raise BackupError("source revision has an invalid storage reference")
    app_dir = root / app_id
    if _lexists(app_dir) and not _is_real_directory(app_dir):
        raise BackupError("app source path is not a regular directory")
    return app_dir / snapshot_ref


def _valid_storage_ref(value: str) -> bool:
    return bool(value) and all(
        "a" <= character <= "z"
        or "A" <= character <= "Z"
        or "0" <= character <= "9"
        or character in "_-"
        for character in value
    )


def _read_manifest(path: Path) -> dict[str, object]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise BackupError(f"restore: read manifest: {exc}") from exc
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError(f"restore: parse manifest: {exc}") from exc
    if not isinstance(value, dict):
        raise BackupError("restore: parse manifest: expected a JSON object")
    return value


def _require_regular_file(path: Path, label: str) -> None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise BackupError(f"missing {label} {path}: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise BackupError(f"{label} {path} is not a regular file")


def _validate_backup_tree(root: Path, entry: object) -> None:
    if not isinstance(entry, dict) or type(entry.get("present")) is not bool:
        raise BackupError(f"restore: invalid backup manifest entry for {root.name}")
    expected = entry.get("files"), entry.get("bytes")
    if any(type(value) is not int or value < 0 for value in expected):
        raise BackupError(f"restore: invalid backup manifest totals for {root.name}")
    if entry["present"]:
        if not _is_real_directory(root):
            raise BackupError(f"restore: backup {root.name} directory is missing or invalid")
        actual = _tree_stats(root)
    else:
        if _lexists(root):
            raise BackupError(f"restore: unexpected backup {root.name} directory")
        actual = (0, 0)
    if actual != expected:
        raise BackupError(f"restore: backup {root.name} does not match manifest file and byte counts")


def _check_destination(destination: Path, force: bool) -> None:
    try:
        entries = list(os.scandir(destination))
    except FileNotFoundError:
        return
    except OSError as exc:
        raise BackupError(f"inspect destination {destination}: {exc}") from exc
    if entries and not force:
        raise BackupError(
            f"destination {destination} is not empty; stop easley serve and "
            "pass -force to replace it"
        )


def _iter_tree(root: Path) -> Iterator[Path]:
    stack = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                path = Path(entry.path)
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    yield path
                    continue
                if stat.S_ISDIR(info.st_mode):
                    stack.append(path)
                yield path


def _tree_stats(root: Path) -> tuple[int, int]:
    files = 0
    total = 0
    for path in _iter_tree(root):
        info = os.lstat(path)
        if stat.S_ISREG(info.st_mode):
            files += 1
            total += info.st_size
        elif not stat.S_ISDIR(info.st_mode):
            raise BackupError("backup contains a symbolic link or special file")
    return files, total


def _tree_bytes(root: Path) -> int:
    _, total = _tree_stats(root)
    return total


def _overlapping_paths(
    first: str | os.PathLike[str], second: str | os.PathLike[str]
) -> bool:
    try:
        left = installation_lock.physical_path(first)
        right = installation_lock.physical_path(second)
    except installation_lock.InstallationLockError:
        return True
    return installation_lock.overlaps(left, right)


def _temporary_sibling(destination: Path) -> Path:
    while True:
        candidate = destination.with_name(
            f".{destination.name}.easley-restore-{os.urandom(8).hex()}"
        )
        if not _lexists(candidate):
            return candidate


def _lexists(path: Path) -> bool:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    return True


def _is_real_directory(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    return stat.S_ISDIR(info.st_mode)
