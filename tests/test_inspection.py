from datetime import UTC, datetime

import httpx
import pytest

from easley_core.apps import catalog, inspection
from easley_core.gateway import PLATFORM_CACHE_CONTROL
from easley_core.identity.credentials import stamp
from easley_core.store import models
from easley_core.store.database import Database

BASE = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
pytestmark = pytest.mark.p3


def seed(tmp_path):
    db = Database(tmp_path / "core.db", initialize=True)
    with db.write() as session:
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name="inspect",
            owner_email="owner@inspect.dev",
            host="inspect",
            plan="free",
            created_at=stamp(BASE),
            name_key="inspect",
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        user = models.User(
            email="owner@inspect.dev",
            workspace_id=workspace.id,
            created_at=stamp(BASE),
        )
        session.add(user)
        session.flush()
        session.add(
            models.App(
                id="app_demo",
                workspace_id=workspace.id,
                creator_id=user.id,
                name="demo",
                origin="demo",
                current_version=1,
                digest="digest-1",
                public=0,
                desired="running",
                state="running",
                control_revision=0,
                lifecycle_action_id=0,
                lifecycle_action="",
                lifecycle_stage="",
                lifecycle_detail="",
                port=21000,
                provider_handle="",
                active_version=1,
                active_digest="digest-1",
                active_image_id="",
                active_container_id="",
                observed_attempt_version=0,
                observed_version=0,
                observed_digest="",
                observed_image_id="",
                observed_container_id="",
                runtime_outcome="verified",
                runtime_detail="",
                runtime_updated_at=None,
                created_at=stamp(BASE),
                updated_at=stamp(BASE),
                deleted_at=None,
                delete_outcome="",
                delete_detail="",
                team_editing=0,
            )
        )
        return db, workspace.id, user.id


def test_inspection_sends_one_bounded_loopback_request_with_safe_headers(
    tmp_path,
):
    db, workspace_id, user_id = seed(tmp_path)
    seen = {}

    def upstream(request):
        seen["url"] = str(request.url)
        seen["host"] = request.headers.get("host")
        seen["authorization"] = request.headers.get("authorization")
        seen["cookie"] = request.headers.get("cookie")
        seen["custom"] = request.headers.get("x-custom")
        seen["content_type"] = request.headers.get("content-type")
        seen["body"] = request.read()
        return httpx.Response(
            200,
            headers=[
                ("content-type", "application/json"),
                ("location", "http://127.0.0.1:21000/next"),
                ("set-cookie", "app_session=secret"),
                ("server", "nginx/1.24.0"),
                ("x-dokku-app", "easley-1"),
            ],
            content=b'{"ok":true}',
        )

    try:
        response = inspection.request_app(
            db,
            catalog.Actor(
                workspace_id=workspace_id, user_id=user_id, can_use=True
            ),
            "app_demo",
            inspection.Request(
                method="POST",
                path="/api/items?page=2",
                headers={
                    "Content-Type": "application/json",
                    "Cookie": "easley_session=secret",
                    "Authorization": "Bearer secret",
                    "X-Custom": "dropped",
                },
                body='{"name":"item"}',
            ),
            transport=httpx.MockTransport(upstream),
            public_url="https://demo.example",
            now=lambda: BASE,
        )
    finally:
        db.close()

    assert seen["url"] == "http://127.0.0.1:21000/api/items?page=2"
    assert seen["host"] == "127.0.0.1:21000"
    assert seen["authorization"] is None
    assert seen["cookie"] is None
    assert seen["custom"] is None
    assert seen["content_type"] == "application/json"
    assert seen["body"] == b'{"name":"item"}'

    assert response.status == 200
    assert response.body == '{"ok":true}'
    assert response.encoding == "utf8"
    assert response.headers["location"] == "https://demo.example/next"
    assert response.headers["cache-control"] == PLATFORM_CACHE_CONTROL
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "cookie" in response.headers["vary"].lower()
    assert "set-cookie" not in response.headers
    assert "server" not in response.headers
    assert "x-dokku-app" not in response.headers
    assert response.evidence.active_version_before == 1
    assert response.evidence.active_version_after == 1
