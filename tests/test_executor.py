from pathlib import Path
from threading import Event

import pytest
from sqlalchemy import select

from easley_core.apps.executor import DeployInterrupted, Executor, VerifiedRelease
from easley_core.gateway import serving_decision
from easley_core.source.locks import Manager, runtime_key
from easley_core.source.package import pack
from easley_core.store.database import Database
from easley_core.store.models import App, AppOperation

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

        with database.read() as session:
            app = session.get(App, app_id)
            assert app.active_version == previous.version
            assert serving_decision(app).available is old_release_proven
            assert session.get(AppOperation, operation_id).state == "failed"
    finally:
        database.close()
