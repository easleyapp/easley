import asyncio
from urllib.parse import urlsplit

import httpx
import pytest

from easley_core.apps.catalog import Actor, create_app as create_catalog_app
from easley_core.apps.executor import VerifiedRelease
from easley_core.apps.publication import PublishRequest
from easley_core.apps.submissions import (
    BeginRequest,
    Change,
    SubmissionActor,
    WriteRequest,
)
from easley_core.config import load_config
from easley_core.identity.credentials import new_control_session, utcnow
from easley_core.server import create_app
from easley_core.store.models import App, AppOperation
from test_gateway import seed_workspace

pytestmark = pytest.mark.p3


def test_published_app_is_served_through_a_private_origin_after_verified_activation(tmp_path):
    asyncio.run(_publish_and_open_private_app(tmp_path))


async def _publish_and_open_private_app(tmp_path):
    config = load_config(None, {
        "BASE_URL": "https://easley.test",
        "DB_PATH": str(tmp_path / "core.db"),
        "SOURCES_DIR": str(tmp_path / "sources"),
        "DATA_DIR": str(tmp_path / "data"),
        "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
    })
    dockerfile = b"FROM scratch\n"
    port = 21000

    class Provider:
        def deploy(self, work, cancel):
            assert not cancel.is_set()
            assert (work.snapshot / "Dockerfile").read_bytes() == dockerfile
            work.before_stage("deploy")
            with api.state.database.write() as session:
                session.get(App, work.app_id).port = port
            return VerifiedRelease(
                work.app_id, work.version, work.digest, "test-image", "test-container", port,
            )

    def upstream(request):
        assert request.url.port == port
        assert "easley_site" not in request.headers.get("cookie", "")
        return httpx.Response(200, content=b"private app")

    api = create_app(
        config, app_provider=Provider(), app_transport=httpx.MockTransport(upstream),
    )
    async with (
        api.router.lifespan_context(api),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api),
            base_url=config.base_url,
            follow_redirects=False,
        ) as client,
    ):
        database = api.state.database
        hosting = api.state.hosting
        workspace_id, user_id = seed_workspace(database, host="fixture")
        actor = Actor(workspace_id, user_id, can_manage=True)
        sub_actor = SubmissionActor(workspace_id, user_id)
        created = create_catalog_app(database, actor, "private-app", "create-fixture", utcnow())
        submission = hosting.submissions.begin(
            sub_actor, BeginRequest(created.app.id, 0, "begin-fixture", utcnow()),
        )
        written = hosting.submissions.write(
            sub_actor,
            WriteRequest(
                submission.operation_id, submission.revision, "write-fixture",
                [Change("put_file", "Dockerfile", dockerfile.decode(), "utf8")],
            ),
        )
        result = hosting.publication.publish(
            sub_actor,
            PublishRequest(submission.operation_id, written.revision, "publish-fixture"),
        )
        assert result.deployment_requested

        async with asyncio.timeout(5):
            while True:
                with database.read() as session:
                    operation = session.get(AppOperation, result.deployment_operation_id)
                if operation.finished_at is not None:
                    break
                await asyncio.sleep(0.02)
        assert operation.state == "completed"

        with database.write() as session:
            control_session, control_token, _ = new_control_session(user_id, utcnow())
            session.add(control_session)
        client.cookies.set(
            "easley_session", control_token, domain=urlsplit(config.base_url).hostname,
        )
        app_url = config.site_origin(created.app.origin) + "/private?key=value"
        handoff = await client.get(app_url)
        assert handoff.status_code == 302
        issued = await client.get(handoff.headers["location"])
        assert issued.status_code == 303
        redeemed = await client.get(issued.headers["location"])
        assert redeemed.status_code == 303
        assert redeemed.headers["location"] == "/private?key=value"
        response = await client.get(app_url)
        assert (response.status_code, response.content) == (200, b"private app")

        await _use_customers(client, config, created.app)


async def _use_customers(client, config, app):
    origin = config.site_origin(app.origin)
    block_url = origin + "/__easley/blocks/v1"
    headers = {"Origin": origin}
    request = await client.post(
        block_url + "/directory/contacts", headers=headers,
        json={"name": "Ada & Co", "email": "ada@example.net"},
    )
    assert request.status_code == 201, request.text
    contact = request.json()["id"]
    deals = block_url + "/crm/deals"
    body = {"title": "New deal", "request_id": "hosting-deal", "contact_id": contact}
    created = await client.post(deals, headers=headers, json=body)
    assert created.status_code == 201, created.text
    replay = await client.post(deals, headers=headers, json=body)
    assert (replay.status_code, replay.json()) == (201, created.json())
    url = deals + "/" + created.json()["id"]
    assert (await client.get(url)).json()["contact_id"] == contact
    assert (await client.get(url, headers={"X-Easley-App-Key": "invalid"})).status_code == 401
    for path in ("/help-desk/tickets", "/invoices", "/members"):
        assert (await client.get(block_url + path)).status_code == 404
    client.cookies.clear()
    assert (await client.get(url)).status_code == 401
