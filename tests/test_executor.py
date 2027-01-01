from pathlib import Path
from threading import Event

import pytest
from sqlalchemy import select

from easley_core.apps.executor import DeployInterrupted, Executor, VerifiedRelease
from easley_core.audit import project_history
from easley_core.gateway import serving_decision
from easley_core.source.locks import Manager, runtime_key
from easley_core.source.package import pack
from easley_core.store.database import Database
from easley_core.store.models import App, AppOperation, WorkspaceAdminEvent

pytestmark = pytest.mark.p3


class FailedDeployment:
    def __init__(self, prior_release: VerifiedRelease | None) -> None:
        self.prior_release = prior_release

    def deploy(self, request, cancel):
        raise DeployInterrupted(self.prior_release)


@pytest.mark.parametrize("old_release_proven", (True, False), ids=("verified-first", "uncertain"))
def test_failed_deploy_serves_only_a_still_proven_previous_release(
    core_sample, tmp_path, old_release_proven
):
    database_path = tmp_path / "executor.db"
    database_path.write_bytes((core_sample / "core.db").read_bytes())
    database = Database(database_path)
    locks = Manager(tmp_path / "locks")
    try:
        with database.write() as session:
            app = session.scalar(select(App).where(App.name == "acme-portal"))
            app_id = app.id
            previous = VerifiedRelease(
                app.id, app.active_version, app.active_digest,
                app.active_image_id, app.active_container_id, app.port,
            )
            operation = session.scalars(
                select(AppOperation)
                .where(AppOperation.app_id == app_id, AppOperation.kind == "deploy")
                .order_by(AppOperation.id.desc())
            ).first()
            operation_id = operation.id
            operation.state = "queued"

        def verified_snapshot(revision) -> Path:
            path = core_sample / "sources" / revision.app_id / revision.snapshot_ref
            assert pack(path).digest == revision.digest
            return path

        executor = Executor(
            database,
            FailedDeployment(previous if old_release_proven else None),
            lambda identity, cancel: locks.acquire(runtime_key(identity), cancel=cancel),
            verified_snapshot,
            delete_storage=lambda *_: pytest.fail("Deployment attempted to delete app data"),
        )

        with pytest.raises(DeployInterrupted):
            executor.run(operation_id, Event())
        executor.run(operation_id, Event())

        with database.read() as session:
            app = session.get(App, app_id)
            assert app.active_version == previous.version
            assert serving_decision(app).available is old_release_proven
            operation = session.get(AppOperation, operation_id)
            assert operation.state == "failed"
            event = session.scalars(select(WorkspaceAdminEvent).where(
                WorkspaceAdminEvent.action == "app_deploy_finished",
            )).one()
            result = project_history(event, "creator@example.com")
            assert result["operation_id"] == operation_id
            assert result["source_version"] == operation.source_version
            assert result["app_id"] == app_id
            assert result["outcome"] == "failed"
            assert result["source"] == result["actor_type"] == "system"
    finally:
        database.close()


@pytest.mark.parametrize("abandoned", [False, True], ids=["skipped-claim", "abandoned-build"])
def test_terminal_deploy_records_audit_without_reaching_provider(core_sample, tmp_path, abandoned):
    database_path = tmp_path / "executor.db"
    database_path.write_bytes((core_sample / "core.db").read_bytes())
    database = Database(database_path)
    locks = Manager(tmp_path / "locks")
    try:
        with database.write() as session:
            app = session.scalar(select(App).where(App.name == "acme-portal"))
            operation = session.scalars(
                select(AppOperation)
                .where(AppOperation.app_id == app.id, AppOperation.kind == "deploy")
                .order_by(AppOperation.id.desc())
            ).first()
            operation_id = operation.id
            if abandoned:
                operation.state = "running"
                operation.stage = "deploy"
            else:
                operation.state = "queued"
                app.current_version += 1
        executor = Executor(
            database,
            FailedDeployment(None),
            lambda identity, cancel: locks.acquire(runtime_key(identity), cancel=cancel),
            lambda *_: pytest.fail("Unexpected deployment execution"),
            delete_storage=lambda *_: pytest.fail("Unexpected deletion"),
        )
        for _ in range(2):
            if abandoned:
                executor.recover_abandoned(lambda identity: locks.try_acquire(runtime_key(identity)))
            else:
                executor.run(operation_id, Event())
        with database.read() as session:
            operation = session.get(AppOperation, operation_id)
            assert operation.state == ("failed" if abandoned else "skipped")
            event = session.scalars(select(WorkspaceAdminEvent).where(
                WorkspaceAdminEvent.action == "app_deploy_finished",
            )).one()
            result = project_history(event, "creator@example.com")
            assert result["operation_id"] == operation.id
            assert result["outcome"] == operation.state
    finally:
        database.close()
