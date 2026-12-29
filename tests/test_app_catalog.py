from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier

import pytest
from sqlalchemy import func, select

from easley_core.apps import catalog
from easley_core.identity.credentials import stamp
from easley_core.store import models
from easley_core.store.database import Database

BASE = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
pytestmark = pytest.mark.p3


def seed_workspace_and_owner(db):
    with db.write() as session:
        workspace = models.Workspace(
            kind="domain",
            domain="example.com",
            name="Example",
            owner_email="",
            host="example",
            plan="free",
            created_at=stamp(BASE),
            name_key="example",
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        user = models.User(
            email="owner@example.com",
            workspace_id=workspace.id,
            created_at=stamp(BASE),
        )
        session.add(user)
        session.flush()
        return workspace.id, user.id


def count(db, model):
    with db.read() as session:
        return session.scalar(select(func.count()).select_from(model))


def test_create_replay_and_quota_are_decided_inside_the_writer_lock(tmp_path):
    path = tmp_path / "catalog.db"
    first = Database(path, initialize=True)
    second = Database(path)
    workspace_id, user_id = seed_workspace_and_owner(first)
    actor = catalog.Actor(
        workspace_id=workspace_id,
        user_id=user_id,
        can_read=True,
        can_manage=True,
    )
    rendezvous = Barrier(8, timeout=10)

    def create(index):
        database = first if index % 2 == 0 else second
        rendezvous.wait()
        try:
            result = catalog.create_app(
                database,
                actor,
                f"app-{index}",
                f"create-{index}",
                BASE,
                now=BASE,
            )
            return index, result.app.id
        except catalog.WorkspaceAppLimitReached as exc:
            return index, exc.limit

    try:
        with ThreadPoolExecutor(8) as executor:
            futures = [executor.submit(create, index) for index in range(8)]
            outcomes = [future.result(timeout=15) for future in futures]
        created = [
            (index, value)
            for index, value in outcomes
            if isinstance(value, str)
        ]
        limited = [
            (index, value)
            for index, value in outcomes
            if isinstance(value, int)
        ]
        assert len(created) == 3
        assert [limit for _, limit in limited] == [3] * 5
        assert count(first, models.App) == 3
        assert count(first, models.AppOperation) == 3

        index, app_id = created[0]
        replay = catalog.create_app(
            second,
            actor,
            f"app-{index}",
            f"create-{index}",
            BASE,
            now=BASE,
        )
        assert replay.replayed is True
        assert replay.app.id == app_id
        assert count(second, models.App) == 3

        with pytest.raises(catalog.RequestIdReused):
            catalog.create_app(
                first,
                actor,
                "other-app",
                f"create-{index}",
                BASE,
                now=BASE,
            )

        summary = catalog.workspace_summary(second, actor)
        assert summary.app_quota.limit == 3
        assert summary.app_quota.used == 3
        assert summary.app_quota.remaining == 0
        assert count(second, models.App) == 3
    finally:
        first.close()
        second.close()
