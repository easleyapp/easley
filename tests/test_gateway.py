import asyncio
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from starlette.requests import ClientDisconnect

from easley_core.config import load_config
from easley_core.gateway import (
    APP_KEY_HEADER,
    PLATFORM_CACHE_CONTROL,
    Gateway,
)
from easley_core.identity.credentials import new_site_session, stamp
from easley_core.identity.handoff import create_app_key
from easley_core.store import models
from easley_core.store.database import Database

BASE = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
CUSTOM_HOST = "desk.acme.dev"
CUSTOM_ORIGIN = "http://desk.acme.dev"
pytestmark = pytest.mark.p3


def gateway_config():
    return load_config(
        None,
        {
            "CLOUDFLARE_ZONE_ID": "a" * 32,
            "CLOUDFLARE_API_TOKEN": "test-token",
            "CUSTOM_DOMAIN_TARGET": "routes.example.net",
        },
    )


def seed_workspace(db, *, host):
    with db.write() as session:
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name=host,
            owner_email=f"owner@{host}.dev",
            host=host,
            plan="free",
            created_at=stamp(BASE),
            name_key=host,
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        user = models.User(
            email=f"owner@{host}.dev",
            workspace_id=workspace.id,
            created_at=stamp(BASE),
        )
        session.add(user)
        session.flush()
        return workspace.id, user.id


def seed_app(
    db,
    workspace_id,
    user_id,
    *,
    origin,
    public=False,
    desired="running",
    state="running",
    current_version=1,
    active_version=1,
    active_digest="digest-1",
    port=21000,
    runtime_outcome="verified",
):
    with db.write() as session:
        app = models.App(
            id=f"app_{origin}",
            workspace_id=workspace_id,
            creator_id=user_id,
            name=origin,
            origin=origin,
            current_version=current_version,
            digest=active_digest,
            public=1 if public else 0,
            desired=desired,
            state=state,
            control_revision=0,
            lifecycle_action_id=0,
            lifecycle_action="",
            lifecycle_stage="",
            lifecycle_detail="",
            port=port,
            provider_handle="",
            active_version=active_version,
            active_digest=active_digest,
            active_image_id="",
            active_container_id="",
            observed_attempt_version=0,
            observed_version=0,
            observed_digest="",
            observed_image_id="",
            observed_container_id="",
            runtime_outcome=runtime_outcome,
            runtime_detail="",
            runtime_updated_at=None,
            created_at=stamp(BASE),
            updated_at=stamp(BASE),
            deleted_at=None,
            delete_outcome="",
            delete_detail="",
            team_editing=0,
        )
        session.add(app)
    return app.id


def seed_native_session(db, user_id, origin):
    with db.write() as session:
        row, token, _ = new_site_session(user_id, origin, BASE)
        session.add(row)
    return token


def seed_custom_binding(db, workspace_id, user_id, app_id, *, generation=1):
    with db.write() as session:
        group = models.CustomDomainGroup(
            id="grp_desk",
            workspace_id=workspace_id,
            actor_id=user_id,
            claim_value="_easley",
            dns_provider="cloudflare",
            draft_expires_at=stamp(BASE),
            verified_at=stamp(BASE - timedelta(days=1)),
            verified_by=user_id,
            app_id=app_id,
            intent="connect",
            generation=generation,
            revision=0,
            removed_at=None,
            cleanup_state="none",
            cleanup_attempts=0,
            cleanup_next_at=None,
            cleanup_error_code="",
            cleanup_lease_owner="",
            cleanup_lease_expires_at=None,
            created_at=stamp(BASE),
            updated_at=stamp(BASE),
        )
        session.add(group)
        session.flush()
        domain = models.CustomDomain(
            id="dom_desk",
            group_id=group.id,
            workspace_id=workspace_id,
            hostname=CUSTOM_HOST,
            role="primary",
            verified_at=stamp(BASE - timedelta(days=1)),
            verified_by=user_id,
            provider_hostname_id="",
            provider_create_state="none",
            provider_create_started_at=None,
            provider_create_generation=0,
            provider_status="",
            provider_ssl_status="",
            provider_error_code="",
            validation_json="[]",
            provider_observed_at=None,
            reconcile_owner="",
            reconcile_lease_expires_at=None,
            reconcile_next_at=None,
            reconcile_attempts=0,
            reconcile_error_code="",
            serving_evidence_at=stamp(BASE - timedelta(minutes=5)),
            serving_evidence_generation=generation,
            created_at=stamp(BASE),
            updated_at=stamp(BASE),
        )
        session.add(domain)
    return group.id, domain.id


def seed_custom_session(db, user_id, workspace_id, app_id, group_id, domain_id):
    with db.write() as session:
        row, token, _ = new_site_session(user_id, CUSTOM_HOST, BASE)
        session.add(row)
        session.flush()
        session.add(
            models.CustomDomainSession(
                session_id=row.id,
                workspace_id=workspace_id,
                domain_id=domain_id,
                group_id=group_id,
                hostname=CUSTOM_HOST,
                app_id=app_id,
                generation=1,
                created_at=stamp(BASE),
            )
        )
    return token


async def send(gateway, base_url, path, *, method="GET", headers=None, cookies=None, content=None):
    transport = httpx.ASGITransport(app=gateway)
    async with httpx.AsyncClient(
        transport=transport,
        base_url=base_url,
        follow_redirects=False,
        cookies=cookies,
    ) as client:
        return await client.request(
            method, path, headers=headers, content=content
        )


def test_proxy_closes_upstream_after_the_client_disconnects(tmp_path):
    class Upstream(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            yield b"first chunk"
            pytest.fail("Proxy continued reading after the client disconnected")

        async def aclose(self):
            self.closed = True

    async def scenario():
        db = Database(tmp_path / "core.db", initialize=True)
        stream = Upstream()
        gateway = Gateway(
            gateway_config(), db,
            transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=stream)),
        )
        try:
            workspace, user = seed_workspace(db, host="disconnect")
            seed_app(db, workspace, user, origin="demo", public=True)

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def disconnected(message):
                if message["type"] == "http.response.body":
                    raise BrokenPipeError

            scope = {
                "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"},
                "method": "GET", "scheme": "http", "path": "/stream", "query_string": b"",
                "headers": [(b"host", b"demo.lvh.me:8080")],
            }
            with pytest.raises(ClientDisconnect):
                await gateway(scope, receive, disconnected)
            assert stream.closed
        finally:
            await gateway.aclose()
            db.close()

    asyncio.run(scenario())


def test_proxy_strips_platform_credentials_and_rewrites_internal_location(tmp_path):
    async def scenario():
        db = Database(tmp_path / "core.db", initialize=True)
        try:
            workspace, user = seed_workspace(db, host="stripping")
            app_id = seed_app(db, workspace, user, origin="demo")
            token = seed_native_session(db, user, "demo")
            seen = {}

            def upstream(request):
                seen.clear()
                seen["cookie"] = request.headers.get("cookie", "")
                seen["key"] = request.headers.get(APP_KEY_HEADER)
                seen["host"] = request.headers.get("host")
                seen["path"] = request.url.path
                seen["query"] = request.url.query.decode("latin-1")
                return httpx.Response(
                    200,
                    headers=[
                        ("set-cookie", "easley_site=evil; Path=/"),
                        ("set-cookie", "app_session=ok; Path=/"),
                        ("server", "nginx/1.24.0"),
                        ("x-powered-by", "runtime"),
                        ("x-dokku-app", "easley-1"),
                        ("cache-control", "public, max-age=3600"),
                        ("referrer-policy", "unsafe-url"),
                        ("location", "http://127.0.0.1:21000/next?x=1"),
                    ],
                    content=b"ok",
                )

            gateway = Gateway(
                gateway_config(),
                db,
                transport=httpx.MockTransport(upstream),
                now=lambda: BASE + timedelta(minutes=1),
            )
            response = await send(
                gateway,
                "http://demo.lvh.me:8080",
                "/dashboard?x=1",
                cookies={"easley_site": token, "app_session": "keep"},
            )
            assert response.status_code == 200
            assert response.text == "ok"
            assert "easley_" not in seen["cookie"]
            assert "app_session=keep" in seen["cookie"]
            assert seen["key"] is None
            assert seen["host"] == "127.0.0.1:21000"
            assert seen["path"] == "/dashboard"
            assert seen["query"] == "x=1"
            assert response.headers["location"] == "http://demo.lvh.me:8080/next?x=1"
            assert response.headers["cache-control"] == PLATFORM_CACHE_CONTROL
            assert response.headers["x-content-type-options"] == "nosniff"
            assert response.headers["referrer-policy"] == "same-origin"
            assert "cookie" in response.headers["vary"].lower()
            for name in ("server", "x-powered-by", "x-dokku-app"):
                assert name not in response.headers
            assert response.headers.get_list("set-cookie") == ["app_session=ok; Path=/"]

            plain_key, _ = create_app_key(
                db, app_id=app_id, workspace_id=workspace, user_id=user
            )
            keyed = await send(
                gateway,
                "http://demo.lvh.me:8080",
                "/api/data",
                headers={APP_KEY_HEADER: plain_key},
            )
            assert keyed.status_code == 200
            assert seen["key"] is None
            assert "easley_" not in seen["cookie"]
            assert APP_KEY_HEADER.lower() in " ".join(
                keyed.headers.get_list("vary")
            ).lower()

            keyed_write = await send(
                gateway,
                "http://demo.lvh.me:8080",
                "/api/write",
                method="POST",
                headers={APP_KEY_HEADER: plain_key},
                content=b"key-body",
            )
            assert keyed_write.status_code == 200
            assert seen["key"] is None
            await gateway.aclose()
        finally:
            db.close()

    asyncio.run(scenario())


def test_serving_gate_fails_closed_instead_of_trusting_a_port(tmp_path):
    async def scenario():
        db = Database(tmp_path / "core.db", initialize=True)
        try:
            workspace, user = seed_workspace(db, host="gates")
            for index, (origin, options) in enumerate(
                (
                    ("stopped", {"desired": "stopped", "state": "stopped"}),
                    ("drifted", {"runtime_outcome": "mismatch"}),
                    ("empty", {"active_version": 0, "active_digest": ""}),
                    ("mismatch", {"active_version": 2, "current_version": 1}),
                )
            ):
                seed_app(
                    db,
                    workspace,
                    user,
                    origin=origin,
                    port=21001 + index,
                    **options,
                )

            def upstream(request):
                raise AssertionError("a closed serving decision reached the app")

            gateway = Gateway(
                gateway_config(),
                db,
                transport=httpx.MockTransport(upstream),
                now=lambda: BASE + timedelta(minutes=1),
            )
            for origin in ("stopped", "drifted", "empty", "mismatch"):
                response = await send(
                    gateway,
                    f"http://{origin}.lvh.me:8080",
                    "/",
                    cookies={"easley_site": seed_native_session(db, user, origin)},
                )
                assert response.status_code == 503
                assert "127.0.0.1" not in response.text
            missing = await send(gateway, "http://missing.lvh.me:8080", "/")
            assert missing.status_code == 404
            await gateway.aclose()
        finally:
            db.close()

    asyncio.run(scenario())


def test_custom_origin_rechecks_exact_binding_and_private_origin(tmp_path):
    async def scenario():
        db = Database(tmp_path / "core.db", initialize=True)
        try:
            workspace, user = seed_workspace(db, host="custom")
            app_id = seed_app(db, workspace, user, origin="customapp")
            group_id, domain_id = seed_custom_binding(
                db, workspace, user, app_id
            )
            token = seed_custom_session(
                db, user, workspace, app_id, group_id, domain_id
            )
            calls = []

            def upstream(request):
                calls.append(request.headers.get("origin"))
                return httpx.Response(200, content=b"custom")

            gateway = Gateway(
                gateway_config(),
                db,
                transport=httpx.MockTransport(upstream),
                now=lambda: BASE + timedelta(minutes=1),
            )
            response = await send(
                gateway,
                CUSTOM_ORIGIN,
                "/page?a=1",
                cookies={"easley_site": token},
            )
            assert response.status_code == 200
            assert response.text == "custom"

            unknown = await send(gateway, "http://other.acme.dev", "/")
            assert unknown.status_code == 404

            rejected = await send(
                gateway,
                CUSTOM_ORIGIN,
                "/write",
                method="POST",
                headers={"origin": "https://evil.example"},
                cookies={"easley_site": token},
                content=b"nope",
            )
            assert rejected.status_code == 403
            assert rejected.headers["referrer-policy"] == "no-referrer"
            assert len(calls) == 1

            accepted = await send(
                gateway,
                CUSTOM_ORIGIN,
                "/write",
                method="POST",
                headers={"origin": CUSTOM_ORIGIN},
                cookies={"easley_site": token},
                content=b"body",
            )
            assert accepted.status_code == 200
            assert calls[-1] == CUSTOM_ORIGIN

            with db.write() as session:
                domain = session.get(models.CustomDomain, domain_id)
                domain.serving_evidence_generation = 2
            stale = await send(
                gateway,
                CUSTOM_ORIGIN,
                "/page",
                cookies={"easley_site": token},
            )
            assert stale.status_code == 404
            assert len(calls) == 2
            await gateway.aclose()
        finally:
            db.close()

    asyncio.run(scenario())
