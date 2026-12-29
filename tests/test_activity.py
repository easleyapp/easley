"""The workspace Activity reader stays scoped, filtered and payload-free."""

from __future__ import annotations

import html
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from easley_core.activity import (
    AUTH_PUBLIC,
    AUTH_SESSION,
    EVENT_REQUEST,
    EVENT_VISIBILITY,
    ActivityEvent,
    insert_activity,
)
from easley_core.config import load_config
from easley_core.identity.credentials import new_control_session, stamp
from easley_core.store import models
from easley_core.store.database import Database
from easley_core.web.activity_routes import router
from easley_core.web.renderer import Renderer

APP_A = "app_" + "a" * 32
APP_B = "app_" + "b" * 32


def _config():
    return load_config(
        None,
        {
            "EASLEY_ENV": "dev",
            "BASE_URL": "http://localhost:8080",
            "SITE_DOMAIN": "lvh.me",
            "SITE_PORT": "8080",
        },
    )


def _seed(database: Database) -> str:
    now = datetime.now(UTC).replace(microsecond=0)
    with database.write() as session:
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name="Victor",
            owner_email="member@example.com",
            host="victor",
            plan="free",
            created_at=stamp(now),
            name_key="victor",
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        user = models.User(
            email="member@example.com",
            workspace_id=workspace.id,
            created_at=stamp(now),
        )
        session.add(user)
        session.flush()
        row, token, _ = new_control_session(user.id, now)
        session.add(row)
        other = models.Workspace(
            kind="personal",
            domain=None,
            name="Other",
            owner_email="other@example.com",
            host="other",
            plan="free",
            created_at=stamp(now),
            name_key="other",
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(other)
        session.flush()
        other_user = models.User(
            email="other@example.com",
            workspace_id=other.id,
            created_at=stamp(now),
        )
        session.add(other_user)
        session.flush()
        workspace_id, other_id = workspace.id, other.id
    events = [
        ActivityEvent(
            created_at=now,
            workspace_id=workspace_id,
            app_id=APP_A,
            name="calc",
            event=EVENT_REQUEST,
            actor_user_id=user.id,
            actor_email=user.email,
            auth=AUTH_SESSION,
            method="GET",
            path="/one-only.html",
            status=200,
        ),
        ActivityEvent(
            created_at=now - timedelta(seconds=1),
            workspace_id=workspace_id,
            app_id=APP_A,
            name="calc",
            event=EVENT_VISIBILITY,
            actor_user_id=user.id,
            actor_email=user.email,
            auth=AUTH_SESSION,
            detail="made public",
        ),
        ActivityEvent(
            created_at=now - timedelta(seconds=2),
            workspace_id=other_id,
            app_id=APP_B,
            name="calc",
            event=EVENT_REQUEST,
            actor_email="other@example.com",
            auth=AUTH_SESSION,
            method="GET",
            path="/two-only.html",
            status=200,
        ),
        ActivityEvent(
            created_at=now - timedelta(seconds=3),
            workspace_id=workspace_id,
            app_id=APP_A,
            name="calc",
            event=EVENT_REQUEST,
            method="GET",
            path="/unattributed.html",
            status=401,
        ),
        ActivityEvent(
            created_at=now - timedelta(seconds=4),
            workspace_id=workspace_id,
            app_id=APP_A,
            name="calc",
            event=EVENT_REQUEST,
            auth=AUTH_PUBLIC,
            method="GET",
            path="/public.html?token=secret",
            status=200,
        ),
    ]
    with database.write() as session:
        assert insert_activity(session, events) == len(events)
    return token


def test_activity_page_is_workspace_scoped_and_filters(tmp_path):
    database = Database(Path(tmp_path / "activity.db"), initialize=True)
    try:
        token = _seed(database)
        app = FastAPI()
        app.state.database = database
        app.state.config = _config()
        app.state.renderer = Renderer()
        app.include_router(router)
        with TestClient(app, base_url="http://localhost:8080") as client:
            anonymous = client.get("/activity", follow_redirects=False)
            assert anonymous.status_code == 303
            assert anonymous.headers["location"] == "/dashboard/"

            client.cookies.set("easley_session", token, path="/")
            full = client.get("/activity")
            assert full.status_code == 200
            assert "/one-only.html" in full.text
            assert "/two-only.html" not in full.text
            assert "other@example.com" not in full.text
            assert "?token=secret" not in full.text

            filtered = client.get(
                "/activity",
                params={"app": APP_A, "event": "request", "status": "2xx"},
            )
            assert filtered.status_code == 200
            assert "/one-only.html" in filtered.text
            assert "/public.html" in filtered.text
            assert "/unattributed.html" not in filtered.text

            assert client.get("/activity?status=bogus").status_code == 400

            paged = client.get("/activity?limit=1")
            assert paged.status_code == 200
            match = re.search(
                r'href="(/activity\?[^"]*before=[^"]*)"', paged.text
            )
            assert match is not None
            older = client.get(html.unescape(match.group(1)))
            assert older.status_code == 200
            assert "/one-only.html" not in older.text
    finally:
        database.close()
