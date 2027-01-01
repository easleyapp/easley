"""Critical durability cases for source publication acceptance and recovery."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256

import pytest
from sqlalchemy import select

from easley_core.audit import project_history
from easley_core.apps.publication import (
    JOURNAL_COMMITTED,
    JOURNAL_RENAMED,
    PUBLICATION_PENDING,
    SNAPSHOT_COMMITTED,
    SNAPSHOT_PENDING,
    STAGED_SOURCE_UNAVAILABLE,
    PublicationError,
    PublicationLimits,
    PublicationSeams,
    PublicationService,
    PublishRequest,
)
from easley_core.apps.submissions import SubmissionActor
from easley_core.source.validate import RawFile, validate_bytes
from easley_core.store import models
from easley_core.store.database import Database

pytestmark = pytest.mark.p3

NOW = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
STAMP = "2026-12-03T12:00:00Z"
IDLE = "2026-12-04T12:00:00Z"
ABSOLUTE = "2026-12-06T12:00:00Z"
APP_ID = "app_" + "a" * 32


def _op_id(name: str) -> str:
    return "op_" + sha256(name.encode()).hexdigest()[:32]


def _source(index: bytes) -> object:
    return validate_bytes(
        [
            RawFile("Dockerfile", b"FROM scratch\n"),
            RawFile("index.html", index),
        ]
    )


def _seed(tmp_path, *, desired: str = "running"):
    database = Database(tmp_path / "core.db", initialize=True)
    with database.write() as session:
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name="Test",
            owner_email="owner@example.com",
            host="test.easley.test",
            plan="free",
            created_at=STAMP,
            name_key="test",
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        user = models.User(
            email="owner@example.com",
            workspace_id=workspace.id,
            created_at=STAMP,
        )
        session.add(user)
        session.flush()
        app = models.App(
            id=APP_ID,
            workspace_id=workspace.id,
            creator_id=user.id,
            name="demo",
            origin="demo",
            current_version=0,
            digest="",
            public=0,
            desired=desired,
            state="running" if desired == "running" else "stopped",
            control_revision=1,
            lifecycle_action_id=0,
            lifecycle_action="",
            lifecycle_stage="",
            lifecycle_detail="",
            port=0,
            provider_handle="",
            active_version=0,
            active_digest="",
            active_image_id="",
            active_container_id="",
            observed_attempt_version=0,
            observed_version=0,
            observed_digest="",
            observed_image_id="",
            observed_container_id="",
            runtime_outcome="",
            runtime_detail="",
            runtime_updated_at=None,
            created_at=STAMP,
            updated_at=STAMP,
            deleted_at=None,
            delete_outcome="",
            delete_detail="",
            team_editing=0,
        )
        session.add(app)
        session.add(_operation(workspace.id, user.id, "first", base_version=0))
    return database, workspace.id, user.id


def _operation(
    workspace_id: int,
    user_id: int,
    name: str,
    *,
    base_version: int,
    state: str = "open",
) -> models.SubmissionOperation:
    return models.SubmissionOperation(
        id=_op_id(name),
        workspace_id=workspace_id,
        actor_id=user_id,
        kind="begin",
        app_id=APP_ID,
        mode="full" if base_version == 0 else "incremental",
        base_version=base_version,
        state=state,
        revision=1,
        request_hash="",
        request_fingerprint="",
        request_created_at=STAMP,
        receipt_count=0,
        receipt_ttl_nanos=0,
        tree_metadata="",
        upload_metadata="",
        validation_metadata="",
        reserved_bytes=0,
        reserved_objects=0,
        occupied_bytes=0,
        occupied_objects=0,
        payload_cleanup="pending",
        cleanup_reason="",
        cleanup_due_at=None,
        initial_at=STAMP,
        idle_expires_at=IDLE,
        absolute_expires_at=ABSOLUTE,
        terminal_at=None,
        detail_expired=0,
        created_at=STAMP,
        updated_at=STAMP,
    )


def test_publish_replays_once_and_keeps_a_stopped_app_undeployed(tmp_path):
    database, workspace_id, user_id = _seed(tmp_path)
    service = PublicationService(
        database,
        tmp_path / "sources",
        limits=PublicationLimits(),
        now=lambda: NOW,
    )
    actor = SubmissionActor(workspace_id, user_id)
    first = _op_id("first")
    request = PublishRequest(first, 1, "publish-once")
    source = _source(b"<h1>one</h1>")

    accepted = service.publish(actor, request, source)
    assert (accepted.version, accepted.replayed) == (1, False)
    assert accepted.deployment_requested
    with database.read() as session:
        operation = session.get(models.SubmissionOperation, first)
        app = session.get(models.App, APP_ID)
        revision = session.get(models.AppRevision, (APP_ID, 1))
        snapshot = session.get(models.SnapshotOwnership, revision.snapshot_ref)
        journal = session.get(models.PublicationJournal, first)
        assert operation.state == "published"
        assert app.current_version == 1
        assert (snapshot.state, journal.state) == (SNAPSHOT_COMMITTED, JOURNAL_COMMITTED)
    directory = service.verified_snapshot(revision)
    assert (directory / "index.html").read_bytes() == b"<h1>one</h1>"

    replay = service.publish(actor, request, source)
    assert (replay.version, replay.replayed) == (1, True)
    with database.read() as session:
        assert len(session.scalars(select(models.AppRevision)).all()) == 1
        assert len(session.scalars(select(models.AppOperation)).all()) == 1

    reused = PublishRequest(first, 0, "publish-once")
    with pytest.raises(PublicationError) as error:
        service.publish(actor, reused, source)
    assert error.value.code == "request_id_reused"

    (directory / "index.html").write_bytes(b"tampered")
    with pytest.raises(PublicationError) as error:
        service.verified_snapshot(revision)
    assert error.value.code == STAGED_SOURCE_UNAVAILABLE

    with database.write() as session:
        session.add(_operation(workspace_id, user_id, "stopped", base_version=1))
        app = session.get(models.App, APP_ID)
        app.desired = "stopped"
        app.state = "stopped"
    stopped = _op_id("stopped")
    result = service.publish(
        actor, PublishRequest(stopped, 1, "publish-stopped"), _source(b"two")
    )
    assert not result.deployment_requested
    with database.read() as session:
        assert not session.scalars(
            select(models.AppOperation).where(
                models.AppOperation.submission_id == stopped
            )
        ).all()
    database.close()


def test_interrupted_publication_recovers_accepted_bytes_once(tmp_path):
    database, workspace_id, user_id = _seed(tmp_path)
    actor = SubmissionActor(workspace_id, user_id, audit_source="api")
    sources = {}
    service = PublicationService(
        database,
        tmp_path / "sources",
        limits=PublicationLimits(),
        now=lambda: NOW,
        source_assembler=lambda operation: sources[operation.id],
    )
    first = _op_id("first")
    service.publish(
        actor, PublishRequest(first, 1, "recover-v1"), _source(b"<h1>v1</h1>")
    )

    second = _op_id("second")
    second_source = _source(b"<h1>v2</h1>")
    sources[second] = second_source
    with database.write() as session:
        session.add(
            _operation(
                workspace_id,
                user_id,
                "second",
                base_version=1,
            )
        )

    def crash_after_rename(_: str) -> None:
        raise PublicationError(
            PUBLICATION_PENDING,
            "injected crash after rename",
            retryable=True,
        )

    service._seams = PublicationSeams(after_rename=crash_after_rename)
    with pytest.raises(PublicationError) as error:
        service.publish(
            actor, PublishRequest(second, 1, "recover-v2"), second_source
        )
    assert error.value.code == PUBLICATION_PENDING
    with database.read() as session:
        operation = session.get(models.SubmissionOperation, second)
        journal = session.get(models.PublicationJournal, second)
        snapshot = session.get(models.SnapshotOwnership, journal.snapshot_ref)
        assert operation.state == "finalizing"
        assert (journal.state, snapshot.state) == (JOURNAL_RENAMED, SNAPSHOT_PENDING)
        destination = tmp_path / "sources" / journal.relative_dir
        assert (destination / "index.html").read_bytes() == b"<h1>v2</h1>"

    service._seams = PublicationSeams()
    report = service.reconcile()
    assert second in report.resolved
    replay = service.publish(
        actor, PublishRequest(second, 1, "recover-v2"), second_source
    )
    assert (replay.version, replay.replayed) == (2, True)
    with database.read() as session:
        assert session.get(models.SubmissionOperation, second).state == "published"
        assert session.get(models.App, APP_ID).current_version == 2
        revision = session.get(models.AppRevision, (APP_ID, 2))
        assert service.verified_snapshot(revision).is_dir()
        events = session.scalars(select(models.WorkspaceAdminEvent).where(
            models.WorkspaceAdminEvent.action == "app_source_published",
        ).order_by(models.WorkspaceAdminEvent.id)).all()
        accepted = [project_history(event, "creator@example.com") for event in events]
        assert [(event["source_version"], event["source"]) for event in accepted] == [
            (1, "api"), (2, "api"),
        ]
        assert accepted[-1]["operation_id"] == replay.deployment_operation_id

    # A recorded intent with no candidate or destination proves non-acceptance;
    # it must fail instead of treating today's current revision as accepted.
    missing = _op_id("missing")
    missing_source = _source(b"<h1>v3</h1>")
    sources[missing] = missing_source
    reference = "snap_" + "c" * 32
    with database.write() as session:
        session.add(
            _operation(
                workspace_id,
                user_id,
                "missing",
                base_version=2,
                state="finalizing",
            )
        )
        session.add(
            models.SnapshotOwnership(
                snapshot_ref=reference,
                app_id=APP_ID,
                version=0,
                relative_dir=f"{APP_ID}/{reference}",
                state=SNAPSHOT_PENDING,
                operation_id=missing,
                created_at=STAMP,
                updated_at=STAMP,
            )
        )
        session.add(
            models.PublicationJournal(
                operation_id=missing,
                app_id=APP_ID,
                base_version=2,
                new_version=0,
                snapshot_ref=reference,
                relative_dir=f"{APP_ID}/{reference}",
                candidate_digest=missing_source.digest,
                manifest_json='{"runtime":{}}',
                state="prepared",
                request_hash="",
                request_fingerprint="",
                reconcile_attempts=0,
                next_due_at=None,
                created_at=STAMP,
                updated_at=STAMP,
                git_commit="",
                summary="Update version 3",
                restored_from_version=0,
            )
        )
    service.reconcile()
    with database.read() as session:
        assert session.get(models.SubmissionOperation, missing).state == "failed"
        assert session.get(models.App, APP_ID).current_version == 2
        assert session.get(models.AppRevision, (APP_ID, 3)) is None
        assert (
            session.get(models.SnapshotOwnership, reference).state == "abandoned"
        )
    database.close()
