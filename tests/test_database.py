from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from json import loads
from threading import Barrier

from sqlalchemy import func, select

from easley_core.identity.handoff import authorize_app_key
from easley_core.identity.signup import MemberLimitReached, member_usage, sign_in
from easley_core.store.database import Database
from easley_core.store.models import (
    User,
    Workspace,
)


def test_capacity_read_and_write_are_serialized_across_database_instances(
    core_sample, tmp_path
):
    path = tmp_path / "capacity.db"
    path.write_bytes((core_sample / "core.db").read_bytes())
    first, second = Database(path), Database(path)
    rendezvous = Barrier(2, timeout=5)
    now = datetime.fromisoformat("2026-12-02T00:00:00Z")
    try:
        with first.write() as session:
            workspace = session.scalar(select(Workspace).where(Workspace.kind == "domain"))
            workspace_id, domain = workspace.id, workspace.domain
            member_count = select(func.count()).where(User.workspace_id == workspace_id)
            taken = member_usage(session, workspace, now, 3)
            capacity = taken.members + taken.pending + 1
            workspace.member_limit = capacity

        def claim_slot(database, name):
            rendezvous.wait()
            try:
                with database.write() as session:
                    sign_in(session, f"{name}@{domain}", now, capacity)
                return True
            except MemberLimitReached:
                return False

        with ThreadPoolExecutor(2) as executor:
            results = (
                executor.submit(claim_slot, first, "first-last-slot"),
                executor.submit(claim_slot, second, "second-last-slot"),
            )
            assert sum(result.result(timeout=10) for result in results) == 1
        with second.read() as session:
            assert session.scalar(member_count) == taken.members + 1
    finally:
        first.close()
        second.close()


def test_existing_app_key_cannot_select_another_app(core_sample, tmp_path):
    path = tmp_path / "app-key.db"
    path.write_bytes((core_sample / "core.db").read_bytes())
    metadata = loads((core_sample / "credentials.json").read_text())
    extra = metadata["extra"]
    now = datetime.fromisoformat(metadata["generated_at"])
    database = Database(path)
    try:
        apps = extra["apps_by_name"]
        key = extra["app_access_key"]
        identity = authorize_app_key(database, app_id=apps["acme-portal"], key=key, now=now)
        assert identity is not None
        assert identity.app.id == apps["acme-portal"]
        assert authorize_app_key(database, app_id=apps["acme-report"], key=key, now=now) is None
    finally:
        database.close()
