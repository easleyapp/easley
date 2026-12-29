"""Workspace domain page handlers behind the control session."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

from easley_core.domains import (
    Actor,
    AppServing,
    DomainService,
    DomainStore,
)
from easley_core.identity.credentials import new_control_session, stamp
from easley_core.store import models
from easley_core.store.database import Database
from easley_core.web.domain_routes import router
from easley_core.web.renderer import Renderer


class _Apps:
    def resolve_serving(self, app_id: str) -> AppServing:
        return AppServing(app_id=app_id, available=False)


def _seed(database: Database):
    now = datetime.now(UTC)
    with database.write() as session:
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name="Owner Studio",
            owner_email="owner@example.com",
            host="owner.example",
            plan="free",
            created_at=stamp(now),
            name_key="owner studio",
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        user = models.User(
            email="owner@example.com",
            workspace_id=workspace.id,
            created_at=stamp(now),
        )
        session.add(user)
        session.flush()
        control, token, csrf = new_control_session(user.id, now)
        session.add(control)
        return workspace.id, user.id, control.id, token, csrf


def test_workspace_domain_pages_require_session_and_csrf(tmp_path):
    database = Database(tmp_path / "domains.db", initialize=True)
    workspace_id, user_id, session_id, token, csrf = _seed(database)
    service = DomainService(
        DomainStore(database),
        _Apps(),
        workspace_limit=3,
        installation_limit=10,
    )
    app = FastAPI()
    app.state.database = database
    app.state.renderer = Renderer()
    app.state.config = SimpleNamespace(
        is_dev=True,
        base_url="http://localhost:8080",
        session_ttl=timedelta(days=7),
        is_admin=lambda email: False,
        custom_domains=SimpleNamespace(workspace_limit=3),
    )
    app.state.domain_service = service
    app.include_router(router)

    cookies = {"easley_session": token, "easley_csrf": csrf}
    with TestClient(app, base_url="http://localhost:8080") as client:
        anonymous = client.get("/workspace/domains", follow_redirects=False)
        assert anonymous.status_code == 303
        assert anonymous.headers["location"] == (
            "/login?return_to=%2Fworkspace%2Fdomains"
        )

        client.cookies.update(cookies)
        listing = client.get("/workspace/domains")
        assert listing.status_code == 200

        created = client.post(
            "/workspace/domains",
            data={
                "csrf": csrf,
                "domain": "example.com",
                "dns_provider": "cloudflare",
                "request_id": "a" * 20,
            },
            follow_redirects=False,
        )
        assert created.status_code == 303
        detail_url = created.headers["location"].split("?", 1)[0]
        assert detail_url.startswith("/workspace/domains/cdg_")

        detail = client.get(detail_url)
        assert detail.status_code == 200
        assert "example.com" in detail.text

        progress = client.get(detail_url + "/progress")
        assert progress.status_code == 200
        assert len(progress.json()["version"]) == 64

        rejected = client.post(
            detail_url + "/check-ownership",
            data={"csrf": "wrong", "revision": "0"},
        )
        assert rejected.status_code == 403

    actor = Actor(workspace_id, user_id, session_id)
    view = service.get(actor, detail_url.rsplit("/", 1)[-1])
    assert view.hostnames[0].hostname == "example.com"
