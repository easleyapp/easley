import shutil
from datetime import timedelta

import pytest
from sqlalchemy import select

from easley_core.apps.catalog import Actor
from easley_core.apps.hosting import prepare_hosting
from easley_core.apps.publication import PublishRequest
from easley_core.apps.submissions import (
    BeginRequest,
    Change,
    SubmissionActor,
    SubmissionError,
    WriteRequest,
)
from easley_core.audit import project_history
from easley_core.config import load_config
from easley_core.identity.credentials import utcnow
from easley_core.store.database import Database
from easley_core.store.models import App, AppOperation, AppRevision, SubmissionOperation, WorkspaceAdminEvent

pytestmark = pytest.mark.p3


def test_restore_copies_an_immutable_revision_and_replays_without_starting_app(core_sample, tmp_path):
    for name in ("sources", "submissions"):
        shutil.copytree(core_sample / name, tmp_path / name)
    database_path = tmp_path / "core.db"
    shutil.copyfile(core_sample / "core.db", database_path)
    database = Database(database_path)
    try:
        config = load_config(None, {
            "DB_PATH": str(database_path),
            "SOURCES_DIR": str(tmp_path / "sources"),
            "DATA_DIR": str(tmp_path / "data"),
            "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
        })
        hosting = prepare_hosting(database, config)
        with database.read() as session:
            app = session.scalar(select(App).where(App.name == "acme-report"))
            assert app.desired == "stopped"
        actor = Actor(app.workspace_id, app.creator_id, can_manage=True)
        original = hosting.history.current_editable(actor, app.id)
        now = utcnow()
        started = hosting.begin(
            actor,
            BeginRequest(app.id, original.version, "test-incremental", now, mode="incremental"),
        )
        staged = hosting.submissions.write(
            SubmissionActor(app.workspace_id, app.creator_id),
            WriteRequest(
                started.operation_id, started.revision, "test-write",
                [Change("put_file", "new.txt", "updated", "utf8")],
            ),
        )
        changed = hosting.publication.publish(
            SubmissionActor(app.workspace_id, app.creator_id),
            PublishRequest(started.operation_id, staged.revision, "test-publish"),
        )
        assert not changed.deployment_requested
        assert hosting.history.current_editable(actor, app.id).contents["new.txt"] == b"updated"

        arguments = (actor, app.id, original.version, changed.version, "test-restore", now + timedelta(seconds=1))
        accepted = hosting.restore(*arguments)
        assert not accepted.deployment_requested

        def unmeasurable():
            raise OSError("private /var/lib/easley staging")

        hosting.submissions._available_bytes = unmeasurable
        replay = hosting.restore(*arguments)
        assert replay.replayed and replay.version == accepted.version
        restored = hosting.history.current_editable(actor, app.id)
        assert restored.version == changed.version + 1
        assert restored.contents == original.contents
        page = hosting.history.history(actor, app.id, limit=1)
        assert page.revisions[0].restored_from_version == original.version
        assert page.revisions[0].is_current and not page.revisions[0].is_active
        with database.read() as session:
            assert session.get(App, app.id).desired == "stopped"
            revision = session.get(AppRevision, (app.id, accepted.version))
            assert revision.git_commit and revision.digest == original.digest
            assert session.scalar(select(AppOperation.id).where(
                AppOperation.app_id == app.id,
                AppOperation.source_version >= changed.version,
            )) is None
            event = session.scalars(select(WorkspaceAdminEvent).where(
                WorkspaceAdminEvent.action == "app_source_restored",
            )).one()
            restored_event = project_history(event, "creator@example.com")
            assert restored_event["restored_from_version"] == original.version
            assert restored_event["source_version"] == accepted.version
            assert "operation_id" not in restored_event
    finally:
        database.close()


def test_restore_enforces_configured_free_space_without_injection(
    core_sample, tmp_path
):
    from sqlalchemy import func, select

    for name in ("sources", "submissions"):
        shutil.copytree(core_sample / name, tmp_path / name)
    database_path = tmp_path / "core.db"
    shutil.copyfile(core_sample / "core.db", database_path)
    database = Database(database_path)
    try:
        config = load_config(None, {
            "DB_PATH": str(database_path),
            "SOURCES_DIR": str(tmp_path / "sources"),
            "DATA_DIR": str(tmp_path / "data"),
            "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
            "SOURCE_MIN_FREE_BYTES": str(1 << 62),
        })
        hosting = prepare_hosting(database, config)
        with database.read() as session:
            app = session.scalar(select(App).where(App.name == "acme-report"))
            before = session.scalar(
                select(func.count()).select_from(SubmissionOperation)
            )
        actor = Actor(app.workspace_id, app.creator_id, can_manage=True)
        with pytest.raises(SubmissionError) as denied:
            hosting.restore(
                actor, app.id, 1, app.current_version,
                "restore-no-space", utcnow(),
            )
        assert denied.value.code == "staging_unavailable"
        assert denied.value.retryable
        with database.read() as session:
            assert session.scalar(
                select(func.count()).select_from(SubmissionOperation)
            ) == before
            assert session.get(App, app.id).current_version == 1
            assert session.scalar(
                select(func.count()).select_from(AppRevision)
                .where(AppRevision.app_id == app.id)
            ) == 1
    finally:
        database.close()
