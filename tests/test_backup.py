import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path

import pytest
from sqlalchemy import select

from easley_core.config import load_config
from easley_core.maintenance import BackupError, backup, installation_lock, restore
from easley_core.maintenance.installation_lock import InstallationLockError
from easley_core.server import create_app
from easley_core.source import gitstore
from easley_core.store.database import Database
from easley_core.store.models import (
    App, AppRevision, RemovedMember, User, WorkspaceAdminEvent, WorkspacePolicy,
)
from easley_core.store.readonly import InvalidStore, open_readonly


def _config(database, sources, data, submissions):
    return load_config(
        None,
        {
            "EASLEY_ENV": "dev",
            "DB_PATH": str(database),
            "SOURCES_DIR": str(sources),
            "DATA_DIR": str(data),
            "SUBMISSIONS_DIR": str(submissions),
            "BASE_URL": "http://localhost:8080",
            "SITE_DOMAIN": "lvh.me",
            "SITE_PORT": "8080",
            "LISTEN_HTTP": ":8080",
            "BEHIND_PROXY": "false",
            "LOG_LEVEL": "error",
        },
    )


def _tree(root):
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


@pytest.fixture
def empty_backup(tmp_path):
    live = tmp_path / "live"
    live.mkdir()
    db_path = live / "easley.db"
    Database(db_path, initialize=True).close()
    (live / "data").mkdir()
    return backup(
        _config(db_path, live / "sources", live / "data", live / "submissions"),
        tmp_path / "backups",
    ).directory


def test_restore_requires_force_for_existing_database_sidecars(empty_backup, tmp_path):
    database = tmp_path / "restored.db"
    config = _config(database, tmp_path / "sources", tmp_path / "data", tmp_path / "submissions")
    wal = tmp_path / f"{database.name}-wal"
    shm = tmp_path / f"{database.name}-shm"

    shm.write_bytes(b"existing sidecar")
    with pytest.raises(BackupError, match="exists"):
        restore(config, empty_backup)
    assert not database.exists()
    assert shm.read_bytes() == b"existing sidecar"
    shm.rename(wal)
    with pytest.raises(BackupError, match="exists"):
        restore(config, empty_backup)
    shm.write_bytes(b"existing sidecar")
    restore(config, empty_backup, force=True)
    assert database.is_file()
    assert not wal.exists() and not shm.exists()


def test_restore_refuses_incomplete_app_data_before_replacing_destination(core_sample, tmp_path):
    db = tmp_path / "live.db"
    db.write_bytes((core_sample / "core.db").read_bytes())
    database = Database(db)
    try:
        with database.read() as session:
            app_id = session.scalar(select(App.id).where(App.deleted_at.is_(None)))
    finally:
        database.close()
    assert app_id
    record = Path("data", app_id, "records.txt")
    live_file = tmp_path / record
    live_file.parent.mkdir(parents=True)
    live_file.write_bytes(b"original records")
    directory = backup(
        _config(db, core_sample / "sources", tmp_path / "data", tmp_path / "submissions"),
        tmp_path / "backups",
    ).directory
    target = tmp_path / "target"
    config = _config(target / "db", target / "sources", target / "data", target / "submissions")
    restore(config, directory)
    original_database = (target / "db").read_bytes()
    (directory / record).unlink()

    with pytest.raises(BackupError, match="data .*manifest"):
        restore(config, directory, force=True)
    assert (target / record).read_bytes() == b"original records"
    assert (target / "db").read_bytes() == original_database


def test_rotate_accepts_a_backup_without_storage_trees(empty_backup):
    assert {path.name for path in empty_backup.iterdir()} == {"database.sqlite", "manifest.json"}
    script = Path(__file__).resolve().parents[1] / "scripts" / "rotate-local-backups.py"
    result = subprocess.run(
        [sys.executable, str(script), "-out", str(empty_backup.parent), "-pin", empty_backup.name],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert f"Keep {empty_backup.name}" in result.stdout


def test_host_check_ignores_backup_before_manifest_publication(empty_backup, tmp_path):
    old = time.time() - 48 * 3600
    os.utime(empty_backup, (old, old))
    partial = empty_backup.parent / "easley-backup-20991231T235959Z"
    partial.mkdir()
    (partial / "database.sqlite").write_bytes(b"copy in progress")
    (partial / ".manifest.json.tmp").write_text("{}", encoding="utf-8")
    for command in ("curl", "systemctl", "easley"):
        stub = tmp_path / command
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o700)
    env = {
        "PATH": f"{tmp_path}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "EASLEY_DATA_DIR": str(tmp_path / "live" / "data"),
        "EASLEY_BACKUP_DIR": str(empty_backup.parent),
        "EASLEY_BIN": str(tmp_path / "easley"),
        "EASLEY_DISK_MAX_PERCENT": "100",
    }
    script = Path(__file__).resolve().parents[1] / "scripts" / "host-check.sh"
    result = subprocess.run(
        ["sh", str(script)], env=env, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 1
    assert "FAIL backup" in result.stdout
    assert f"newest {empty_backup} is 48h old" in result.stdout


def test_format_two_round_trip_restores_verified_source_and_refuses_to_overwrite(
    core_sample, tmp_path, monkeypatch
):
    reference_db = tmp_path / "upgraded.db"
    reference_db.write_bytes((core_sample / "core.db").read_bytes())
    database = Database(reference_db)
    try:
        with database.write() as session:
            actor = session.scalars(select(User).order_by(User.id)).first()
            workspace_id = actor.workspace_id
            policy = session.get(WorkspacePolicy, workspace_id)
            policy.custom_domains_enabled = 0
            policy.revision += 1
            session.add(WorkspaceAdminEvent(
                workspace_id=workspace_id, actor_id=actor.id, action="hosting_changed",
                detail="Custom domains disabled", invite_id=None, created_at=actor.created_at,
            ))
            member = User(email="removed-backup@example.net", workspace_id=workspace_id, created_at=actor.created_at)
            session.add(member)
            session.flush()
            removed_id = member.id
            session.add(RemovedMember(
                user_id=removed_id, workspace_id=workspace_id, removed_by_id=actor.id,
                removed_at=actor.created_at,
            ))
    finally:
        database.close()
    source_root = core_sample / "sources"
    data_root = core_sample / "data"
    config = _config(
        reference_db, source_root, data_root, tmp_path / "backup-submissions"
    )

    backup_module = import_module("easley_core.maintenance.backup")
    git_command = backup_module._git_command

    def pack_with_late_exit(history, repo, args):
        command = git_command(history, repo, args)
        if args[0] != "pack-objects":
            return command
        return [
            sys.executable, "-c",
            "import os, subprocess, sys, time; status = subprocess.call(sys.argv[1:]); "
            "os.close(1); time.sleep(0.2); sys.exit(status)",
            *command,
        ]

    monkeypatch.setattr(backup_module, "_git_command", pack_with_late_exit)
    result = backup(config, tmp_path / "backups")
    manifest = json.loads((result.directory / "manifest.json").read_text())
    assert manifest["format"] == 2
    assert manifest["provider_config_included"] is False
    assert manifest["sources"]["sources"]["present"] is True
    assert manifest["sources"]["sources"]["files"] > 0
    assert manifest["database"]["rows"]["apps"] > 0
    assert manifest["database"]["rows"]["workspace_policies"] > 0
    assert manifest["database"]["rows"]["workspace_admin_events"] == 1
    assert manifest["database"]["rows"]["removed_members"] == 1

    with open_readonly(reference_db) as session:
        revision = session.scalars(
            select(AppRevision)
            .where(AppRevision.git_commit != "")
            .order_by(AppRevision.app_id, AppRevision.version)
        ).first()
    assert revision is not None
    original_snapshot = (
        source_root / revision.app_id / revision.snapshot_ref
    )

    destination = tmp_path / "restored"
    restored_config = _config(
        destination / "easley.db",
        destination / "sources",
        destination / "data",
        destination / "submissions",
    )
    restored = restore(restored_config, result.directory)
    assert restored.database == destination / "easley.db"

    with open_readonly(destination / "easley.db") as session:
        restored_policy = session.get(WorkspacePolicy, workspace_id)
        assert restored_policy.custom_domains_enabled == 0
        event = session.scalars(select(WorkspaceAdminEvent)).one()
        assert (event.workspace_id, event.action) == (workspace_id, "hosting_changed")
        assert session.get(RemovedMember, removed_id).workspace_id == workspace_id
        restored_revision = session.get(
            AppRevision, {"app_id": revision.app_id, "version": revision.version}
        )
    assert restored_revision is not None
    assert restored_revision.digest == revision.digest
    assert restored_revision.size_bytes == revision.size_bytes

    history = gitstore.Store(destination / "sources")
    assert history.head(revision.app_id) == revision.git_commit
    assert _tree(original_snapshot) == _tree(
        destination / "sources" / revision.app_id / revision.snapshot_ref
    )

    database_digest = hashlib.sha256(
        (destination / "easley.db").read_bytes()
    ).hexdigest()
    with pytest.raises(BackupError, match="exists"):
        restore(restored_config, result.directory)
    assert hashlib.sha256(
        (destination / "easley.db").read_bytes()
    ).hexdigest() == database_digest


_LOCK_HOLDER = """
import sys
from easley_core.maintenance.installation_lock import acquire
mode = sys.argv[2] == "exclusive"
with acquire(sys.argv[1], exclusive=mode):
    print("locked", flush=True)
    sys.stdin.readline()
"""


@contextmanager
def _held_installation_lock(db_path, *, exclusive):
    process = subprocess.Popen(
        [sys.executable, "-c", _LOCK_HOLDER, str(db_path), "exclusive" if exclusive else "shared"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        line = process.stdout.readline()
        if line.strip() != "locked":
            stderr = process.stderr.read()
            process.wait(timeout=5)
            raise AssertionError(f"lock holder failed: {line!r} {stderr}")
        yield process
    finally:
        if process.poll() is None:
            try:
                process.stdin.write("\n")
                process.stdin.flush()
                process.stdin.close()
            except OSError:
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        assert process.returncode == 0, process.stderr.read()


def test_online_backup_stays_available_and_restore_refuses_running_service(tmp_path):
    live = tmp_path / "live"
    live.mkdir()
    db_path = live / "easley.db"
    database = Database(db_path, initialize=True)
    database.close()
    sources = live / "sources"
    data = live / "data"
    submissions = live / "submissions"
    for directory in (sources, data, submissions):
        directory.mkdir()
    (sources / "live-source").write_text("keep", encoding="utf-8")
    config = _config(db_path, sources, data, submissions)
    completed = backup(config, tmp_path / "backups")

    destination = tmp_path / "restored"
    destination.mkdir()
    restored_db = destination / "easley.db"
    restored_db.write_bytes(b"destination-bytes")
    restored_config = _config(
        restored_db,
        destination / "sources",
        destination / "data",
        destination / "submissions",
    )
    with _held_installation_lock(db_path, exclusive=False):
        online = backup(config, tmp_path / "backups-while-serving")
        assert (online.directory / "manifest.json").is_file()
    with _held_installation_lock(restored_db, exclusive=False):
        with pytest.raises(BackupError, match="installation lock"):
            restore(restored_config, completed.directory, force=True)
        assert restored_db.read_bytes() == b"destination-bytes"

    result = restore(restored_config, completed.directory, force=True)
    assert result.database == restored_db
    assert restored_db.read_bytes() != b"destination-bytes"


def test_restore_excludes_service_start_and_online_backup_until_release(tmp_path):
    live = tmp_path / "live"
    live.mkdir()
    db_path = live / "easley.db"
    database = Database(db_path, initialize=True)
    database.close()
    config = _config(
        db_path,
        live / "sources",
        live / "data",
        live / "submissions",
    )
    with _held_installation_lock(db_path, exclusive=True):
        with pytest.raises(BackupError, match="installation lock"):
            backup(config, tmp_path / "backups")
        app = create_app(config)

        async def refused_start():
            with pytest.raises(InstallationLockError, match="installation lock"):
                async with app.router.lifespan_context(app):
                    pass

        asyncio.run(refused_start())

    app = create_app(config)
    async def serve_briefly():
        async with app.router.lifespan_context(app):
            with pytest.raises(InstallationLockError, match="installation lock"):
                installation_lock.acquire(db_path, exclusive=True)
    asyncio.run(serve_briefly())
    with installation_lock.acquire(db_path, exclusive=True):
        pass


def test_restore_failure_releases_lock_and_unreadable_lock_fails_safely(tmp_path):
    live = tmp_path / "live"
    live.mkdir()
    db_path = live / "easley.db"
    database = Database(db_path, initialize=True)
    database.close()
    config = _config(
        db_path,
        live / "sources",
        live / "data",
        live / "submissions",
    )
    invalid = tmp_path / "invalid-backup"
    invalid.mkdir()
    (invalid / "database.sqlite").write_bytes(b"not opened")
    (invalid / "manifest.json").write_text(
        json.dumps({"format": 999}), encoding="utf-8"
    )
    with pytest.raises(BackupError, match="unsupported manifest format"):
        restore(config, invalid)
    with installation_lock.acquire(db_path, exclusive=True):
        pass

    lock_file = installation_lock.lock_path(db_path)
    lock_file.unlink()
    lock_file.mkdir()
    with pytest.raises(InstallationLockError, match="installation lock"):
        installation_lock.acquire(db_path, exclusive=False)
    with pytest.raises(BackupError, match="installation lock"):
        backup(config, tmp_path / "backups")
    lock_file.rmdir()
    lock_file.symlink_to(tmp_path)
    with pytest.raises(InstallationLockError):
        installation_lock.acquire(db_path, exclusive=True)


@pytest.mark.parametrize("destination", ["database-symlink", "nested-root"])
def test_forced_restore_refuses_unsafe_destinations_before_writes(tmp_path, destination):
    original_db = tmp_path / "original.db"
    Database(original_db, initialize=True).close()
    original = _config(
        original_db, tmp_path / "old-sources", tmp_path / "old-data", tmp_path / "old-staging",
    )
    saved = backup(original, tmp_path / "backups")
    live_db = tmp_path / "live.db"
    sources = tmp_path / "sources"
    sources.mkdir()
    sentinel = sources / "sentinel"
    sentinel.write_text("keep", encoding="utf-8")
    data = tmp_path / "data"
    if destination == "database-symlink":
        live_db.symlink_to(original_db)
    else:
        data = sources / "nested"
    config = _config(live_db, sources, data, tmp_path / "staging")
    before = original_db.read_bytes()
    with pytest.raises(BackupError, match="symbolic link|destination paths overlap"):
        restore(config, saved.directory, force=True)
    assert original_db.read_bytes() == before
    assert sentinel.read_text(encoding="utf-8") == "keep"
    assert not live_db.exists() or live_db.is_symlink()


def test_locking_does_not_change_malformed_or_unsupported_database_bytes(tmp_path):
    for name in ("malformed.db", "unsupported.db"):
        db_path = tmp_path / name
        if name == "malformed.db":
            db_path.write_bytes(b"not a sqlite database")
        else:
            with sqlite3.connect(db_path) as connection:
                connection.execute("CREATE TABLE fixture (value TEXT)")
                connection.execute("PRAGMA user_version = 99")
        original = db_path.read_bytes()
        config = _config(
            db_path,
            tmp_path / f"{name}-sources",
            tmp_path / f"{name}-data",
            tmp_path / f"{name}-submissions",
        )
        app = create_app(config)

        async def refused_start(candidate=app):
            with pytest.raises(InvalidStore):
                async with candidate.router.lifespan_context(candidate):
                    pass

        asyncio.run(refused_start())
        assert db_path.read_bytes() == original
        with installation_lock.acquire(db_path, exclusive=True):
            pass
