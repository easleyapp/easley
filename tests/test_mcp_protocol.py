"""MCP protocol boundary: bearer challenge, discovery and one real tool call.

This exercises the stateless Streamable HTTP transport over an in-memory ASGI
transport. It catches an unauthenticated endpoint, a missing tool registration
or an identity that does not reach the tool handler.
"""

import asyncio
import base64
import hashlib
import json
import shutil
from contextlib import asynccontextmanager, closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from pydantic import AnyUrl
from sqlalchemy import func, select

from easley_core.apps import catalog
from easley_core.apps.history import HistoryService
from easley_core.apps.hosting import prepare_hosting
from easley_core.apps.publication import PublicationService, PublishRequest
from easley_core.apps.submissions import (
    BeginRequest,
    SubmissionActor,
    SubmissionService,
    WriteRequest,
)
from easley_core.config import load_config
from easley_core.identity.credentials import hash_secret, stamp
from easley_core.identity.oauth import OAuthService
from easley_core.mcp_transport import build_mcp
from easley_core.mcp_transport.protocol import verify_identity
from easley_core.source import gitstore
from easley_core.starters import CustomersVersion, customers_files, files_for
from easley_core.store import models
from easley_core.store.database import Database

SERVER = "https://fixture.easley.test"
PLAIN = "mcp-protocol-fixture-token"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

TOOL_NAMES = [
    "create_app",
    "deploy_app",
    "get_app",
    "issue_api_access",
    "list_apps",
    "manage_app",
]


@pytest.fixture
def database(core_sample, tmp_path):
    path = tmp_path / "core.db"
    shutil.copy(core_sample / "core.db", path)
    opened = Database(path)
    try:
        yield opened
    finally:
        opened.close()


def _seed_bearer(database):
    with database.read() as session:
        user = session.scalars(select(models.User).order_by(models.User.id)).first()
        client_id = session.scalar(select(models.OAuthClient.id).limit(1))
        assert user is not None
    with database.write() as session:
        if client_id is None:
            session.add(
                models.OAuthClient(
                    id="mcp-protocol-client",
                    redirect_uris="[]",
                    created_at=stamp(NOW),
                )
            )
            client_id = "mcp-protocol-client"
        session.add(
            models.OAuthToken(
                token_hash=hash_secret(PLAIN),
                family_id="mcp-protocol-family",
                kind="access",
                user_id=user.id,
                client_id=client_id,
                resource=SERVER + "/mcp",
                scope="mcp",
                expires_at=stamp(NOW + timedelta(hours=1)),
                revoked_at=None,
                created_at=stamp(NOW),
            )
        )


def _lifespan(
    transport, database, oauth, submission, publication, history, hosting=None
):
    @asynccontextmanager
    async def lifespan(app):
        async with transport.run(
            database,
            oauth,
            hosting=hosting,
            submission=submission,
            publication=publication,
            history=history,
        ):
            yield

    return lifespan


def test_mcp_challenges_bearer_and_lists_and_reads_apps(database, tmp_path):
    config = load_config(
        None,
        {
            "BASE_URL": SERVER,
            "SITE_DOMAIN": "easley.test",
            "SITE_PORT": "",
        },
    )
    _seed_bearer(database)
    oauth = OAuthService(
        database,
        base_url=SERVER,
        mcp_resource=config.mcp_resource,
        api_resource=config.api_resource,
        now=lambda: NOW,
    )
    staging = tmp_path / "staging"
    sources = tmp_path / "sources"
    sources.mkdir(parents=True)
    submission = SubmissionService(database, staging)
    publication = PublicationService(
        database,
        sources,
        git=gitstore.Store(sources),
        lock_root=staging / "locks",
        source_assembler=submission.assemble_for_publication,
    )
    history = HistoryService(
        database, sources, git=gitstore.Store(sources), lock_root=staging / "locks"
    )
    transport = build_mcp(config)
    app = FastAPI(
        lifespan=_lifespan(
            transport, database, oauth, submission, publication, history
        )
    )
    app.include_router(transport.router)

    async def scenario():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url=SERVER
            ) as anonymous:
                response = await anonymous.post(
                    "/mcp",
                    content=b"{}",
                    headers={"Content-Type": "application/json"},
                )
                assert response.status_code == 401
                assert "resource_metadata=" in response.headers["www-authenticate"]

            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=SERVER,
                headers={"Authorization": f"Bearer {PLAIN}"},
            ) as client, streamable_http_client(
                SERVER + "/mcp", http_client=client
            ) as (read, write, _), ClientSession(read, write) as session:
                await session.initialize()
                listed = await session.list_tools()
                assert [tool.name for tool in listed.tools] == TOOL_NAMES
                tools = {tool.name: tool for tool in listed.tools}
                deploy = tools["deploy_app"]
                required = {
                    "app_id", "base_version", "request_id", "request_created_at",
                }
                assert set(deploy.inputSchema["required"]) == required
                assert set(deploy.inputSchema["properties"]) == (
                    required | {"files", "starter"}
                )
                assert deploy.inputSchema["properties"]["starter"]["enum"] == [
                    "python",
                    "customers",
                    "social-links",
                ]
                get_app = tools["get_app"]
                assert "include_history" not in get_app.inputSchema["properties"]
                manage = tools["manage_app"]
                assert manage.inputSchema["properties"]["action"]["enum"] == [
                    "start",
                    "stop",
                    "retry",
                ]
                issue = tools["issue_api_access"]
                assert issue.inputSchema["properties"]["scopes"]["items"]["enum"] == [
                    "apps:read",
                    "apps:manage",
                    "apps:use",
                ]
                for removed_name in (
                    "app_submission",
                    "get_app_access",
                    "get_app_submission",
                    "get_block_source",
                ):
                    removed = await session.call_tool(removed_name, {})
                    assert removed.isError
                resources = await session.list_resources()
                prefix = f"easley://customers/{CustomersVersion}/"
                release = customers_files(CustomersVersion)
                assert {str(item.uri) for item in resources.resources} == {
                    prefix + path for path in release
                }
                path = "customers/customers.js"
                source = await session.read_resource(
                    AnyUrl(prefix + path)
                )
                content = files_for("customers")[f"cmd/app/static/{path}"]
                assert source.contents[0].text == content.decode("utf-8")
                customers = await session.read_resource(
                    AnyUrl(prefix + "manifest.json")
                )
                assert customers.contents[0].text == release["manifest.json"].decode("utf-8")
                result = await session.call_tool("list_apps", {})
                assert not result.isError
                payload = result.structuredContent
                assert payload["workspace"]["plan"] == "free"
                quota = payload["workspace"]["app_quota"]
                assert quota["limit"] >= 1
                assert len(payload["apps"]) == quota["used"]
                transfer = payload["transfer_capabilities"]
                assert transfer["staged_edits"] is False
                assert transfer["resume_inspection"] is False
                assert transfer["limits"]["tool_input_bytes"] == 1 << 20
                assert transfer["limits"]["tool_result_bytes"] == 256 << 10
                assert transfer["limits"]["transfer_bytes"] == 16 << 10
                assert transfer["limits"]["read_bytes"] == 16 << 10
                default_issue = await session.call_tool("issue_api_access", {})
                assert not default_issue.isError, default_issue.content
                default_grant = default_issue.structuredContent
                assert default_grant["exchange_url"] == (
                    SERVER + "/api/v1/auth/exchange"
                )
                assert default_grant["handoff_code"]
                assert default_grant["scope"] == "apps:read"
                assert "access_token" not in default_grant
                issued = await session.call_tool(
                    "issue_api_access",
                    {"scopes": ["apps:read", "apps:use"]},
                )
                assert not issued.isError, issued.content
                grant = issued.structuredContent
                assert grant["exchange_url"] == SERVER + "/api/v1/auth/exchange"
                assert grant["handoff_code"]
                assert "access_token" not in grant
                assert grant["scope"] == "apps:read apps:use"

    asyncio.run(scenario())


def test_mcp_dev_token_provisions_the_configured_domain_identity(tmp_path):
    database = Database(tmp_path / "dev.db", initialize=True)
    try:
        config = load_config(
            None,
            {
                "EASLEY_ENV": "dev",
                "BASE_URL": "http://localhost:8080",
                "SITE_DOMAIN": "lvh.me",
                "SITE_PORT": "8080",
                "DEV_TOKEN": "dev-secret-token",
                "DEV_EMAIL": "dev@example.com",
                "DEV_WORKSPACE_DOMAIN": "example.com",
            },
        )
        oauth = OAuthService(
            database,
            base_url=config.base_url,
            mcp_resource=config.mcp_resource,
            api_resource=config.api_resource,
            now=lambda: NOW,
        )
        status, identity = verify_identity(
            database, oauth, config, "dev-secret-token"
        )
        assert status == "ok"
        assert identity is not None
        assert identity.email == "dev@example.com"
        assert identity.token_id == 0
        with database.read() as session:
            workspace = session.get(models.Workspace, identity.workspace_id)
            user = session.get(models.User, identity.user_id)
            assert workspace is not None
            assert user is not None
            assert (
                workspace.kind,
                workspace.domain,
                workspace.name,
                workspace.host,
                workspace.plan,
                workspace.owner_email,
            ) == ("domain", "example.com", "example.com", "example", "free", "")
            assert (user.email, user.workspace_id) == (
                "dev@example.com",
                workspace.id,
            )

        status, again = verify_identity(
            database, oauth, config, "dev-secret-token"
        )
        assert status == "ok"
        assert again is not None
        assert again.user_id == identity.user_id
        assert again.workspace_id == identity.workspace_id
        assert verify_identity(
            database, oauth, config, "dev-secret-token-wrong"
        ) == ("unauthorized", None)

        config.env = "prod"
        assert verify_identity(
            database, oauth, config, "dev-secret-token"
        ) == ("unauthorized", None)
    finally:
        database.close()


class _NoopProvider:
    """Fail if a deployment reaches the provider; this test needs no runtime."""

    def deploy(self, work, cancel):
        raise AssertionError("provider work is not part of this protocol test")

    def start(self, work, cancel):
        raise AssertionError("provider work is not part of this protocol test")

    def stop(self, app, cancel):
        raise AssertionError("provider work is not part of this protocol test")

    def delete(self, app, cancel):
        raise AssertionError("provider work is not part of this protocol test")


def test_mcp_customers_publish_inspect_restore_and_replay(tmp_path):
    config = load_config(
        None,
        {
            "BASE_URL": SERVER,
            "SITE_DOMAIN": "easley.test",
            "SITE_PORT": "",
            "DB_PATH": str(tmp_path / "core.db"),
            "SOURCES_DIR": str(tmp_path / "sources"),
            "DATA_DIR": str(tmp_path / "data"),
            "SUBMISSIONS_DIR": str(tmp_path / "staging"),
        },
    )
    database = Database(Path(config.db_path), initialize=True)
    try:
        with database.write() as session:
            workspace = models.Workspace(
                kind="personal",
                domain=None,
                name="MCP Customers Workspace",
                owner_email="mcp@example.test",
                host="mcp-customers",
                plan="free",
                created_at=stamp(NOW),
                name_key="mcp customers workspace",
                app_limit=None,
                member_limit=None,
                limits_revision=0,
            )
            session.add(workspace)
            session.flush()
            user = models.User(
                email="mcp@example.test",
                workspace_id=workspace.id,
                created_at=stamp(NOW),
            )
            session.add(user)
            session.flush()
            session.add(
                models.OAuthClient(
                    id="mcp-customers-client",
                    redirect_uris="[]",
                    created_at=stamp(NOW),
                )
            )
            session.add(
                models.OAuthToken(
                    token_hash=hash_secret(PLAIN),
                    family_id="mcp-customers-family",
                    kind="access",
                    user_id=user.id,
                    client_id="mcp-customers-client",
                    resource=config.mcp_resource,
                    scope="mcp",
                    expires_at=stamp(NOW + timedelta(hours=1)),
                    revoked_at=None,
                    created_at=stamp(NOW),
                )
            )
            workspace_id = workspace.id
            user_id = user.id

        identity_actor = catalog.Actor(
            workspace_id=workspace_id,
            user_id=user_id,
            can_read=True,
            can_manage=True,
            can_use=True,
        )
        submission_actor = SubmissionActor(
            workspace_id=workspace_id,
            user_id=user_id,
            can_manage=True,
        )
        hosting = prepare_hosting(
            database, config, provider=_NoopProvider()
        )
        oauth = OAuthService(
            database,
            base_url=SERVER,
            mcp_resource=config.mcp_resource,
            api_resource=config.api_resource,
            now=lambda: NOW,
        )
        transport = build_mcp(config)
        app = FastAPI(
            lifespan=_lifespan(
                transport,
                database,
                oauth,
                hosting.submissions,
                hosting.publication,
                hosting.history,
                hosting=hosting,
            )
        )
        app.include_router(transport.router)
        moment = datetime.now(UTC).replace(microsecond=0)
        created_text = moment.isoformat().replace("+00:00", "Z")
        starter_hashes = {
            path: hashlib.sha256(content).hexdigest()
            for path, content in files_for("customers").items()
        }

        def structured(result):
            assert not result.isError, result.content
            payload = result.structuredContent
            assert payload is not None
            return payload

        async def scenario():
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url=SERVER,
                    headers={"Authorization": f"Bearer {PLAIN}"},
                ) as client, streamable_http_client(
                    SERVER + "/mcp", http_client=client
                ) as (read, write, _), ClientSession(read, write) as session:
                    await session.initialize()

                    created = structured(await session.call_tool(
                        "create_app",
                        {
                            "name": "customers-app",
                            "request_id": "mcp-customers-create",
                            "request_created_at": created_text,
                        },
                    ))
                    app_id = created["app"]["id"]
                    unknown_starter = await session.call_tool(
                        "deploy_app",
                        {
                            "app_id": app_id,
                            "base_version": 0,
                            "starter": "unknown",
                            "request_id": "mcp-unknown-starter",
                            "request_created_at": created_text,
                        },
                    )
                    assert unknown_starter.isError
                    uninitialized = structured(await session.call_tool(
                        "get_app", {"app_id": app_id}
                    ))
                    assert uninitialized["app"]["source_version"] == 0

                    hosting.submissions._available_bytes = lambda: 0
                    denied_starter = await session.call_tool(
                        "deploy_app",
                        {
                            "app_id": app_id,
                            "base_version": 0,
                            "starter": "customers",
                            "request_id": "mcp-no-space-starter",
                            "request_created_at": created_text,
                        },
                    )
                    assert denied_starter.isError
                    assert "staging_unavailable" in denied_starter.content[0].text
                    denied_inline = await session.call_tool(
                        "deploy_app",
                        {
                            "app_id": app_id,
                            "base_version": 0,
                            "files": [{
                                "path": "Dockerfile",
                                "content": "FROM scratch\n",
                                "encoding": "utf8",
                            }],
                            "request_id": "mcp-no-space-inline",
                            "request_created_at": created_text,
                        },
                    )
                    assert denied_inline.isError
                    assert "staging_unavailable" in denied_inline.content[0].text
                    with database.read() as db_session:
                        assert db_session.scalar(
                            select(func.count()).select_from(
                                models.SubmissionOperation
                            )
                        ) == 0
                    hosting.submissions._available_bytes = None
                    first = structured(await session.call_tool(
                        "deploy_app",
                        {
                            "app_id": app_id,
                            "base_version": 0,
                            "starter": "customers",
                            "request_id": "mcp-customers-publish",
                            "request_created_at": created_text,
                        },
                    ))
                    submission_id = first["submission_id"]
                    assert first["version"] == 1
                    assert first["replayed"] is False
                    assert first["app"]["source_version"] == 1

                    inventory = structured(await session.call_tool(
                        "get_app",
                        {
                            "app_id": app_id,
                            "source": {
                                "kind": "inventory",
                                "version": 1,
                                "limit": 100,
                            },
                        },
                    ))["source"]
                    assert inventory["complete"] is True
                    entries = {item["path"]: item for item in inventory["files"]}
                    assert set(entries) == set(starter_hashes)
                    assert {
                        path: item["sha256"] for path, item in entries.items()
                    } == starter_hashes

                    staged_read = hosting.submissions.inspect(
                        submission_actor, submission_id, section="files"
                    )
                    assert {
                        item["path"]: item["sha256"]
                        for item in staged_read["files"]
                    } == starter_hashes

                    def unmeasurable():
                        raise OSError("private /var/lib/easley staging")

                    hosting.submissions._available_bytes = unmeasurable
                    replay = structured(await session.call_tool(
                        "deploy_app",
                        {
                            "app_id": app_id,
                            "base_version": 0,
                            "starter": "customers",
                            "request_id": "mcp-customers-publish",
                            "request_created_at": created_text,
                        },
                    ))
                    assert replay["replayed"] is True
                    assert replay["version"] == 1
                    assert replay["submission_id"] == submission_id
                    hosting.submissions._available_bytes = None

                    begin = hosting.begin(
                        identity_actor,
                        BeginRequest(
                            app_id=app_id,
                            base_version=1,
                            request_id="mcp-customers-edit",
                            request_created_at=created_text,
                            mode="incremental",
                        ),
                    )
                    edit_id = begin.operation_id
                    edit_revision = begin.revision
                    written = hosting.submissions.write(
                        submission_actor,
                        WriteRequest(
                            operation_id=edit_id,
                            expected_revision=edit_revision,
                            request_id="mcp-customers-write",
                            changes=[{
                                "type": "put_file",
                                "path": "restore-marker.txt",
                                "content": "published before restore\n",
                                "encoding": "utf8",
                            }],
                        ),
                    )
                    edit_revision = written.revision
                    staged_edit = hosting.submissions.inspect(
                        submission_actor, edit_id, section="files"
                    )
                    assert "restore-marker.txt" in {
                        item["path"] for item in staged_edit["files"]
                    }

                    second = hosting.publication.publish(
                        submission_actor,
                        PublishRequest(
                            operation_id=edit_id,
                            expected_revision=edit_revision,
                            request_id="mcp-customers-publish-2",
                        ),
                    )
                    assert second.version == 2
                    assert second.replayed is False

                    publication = hosting.restore(
                        identity_actor,
                        app_id,
                        1,
                        2,
                        "mcp-customers-restore",
                        created_text,
                    )
                    assert publication.version == 3
                    assert publication.replayed is False

                    restore_submission = publication.operation_id
                    restored_read = hosting.submissions.inspect(
                        submission_actor, restore_submission, section="files"
                    )
                    assert {
                        item["path"]: item["sha256"]
                        for item in restored_read["files"]
                    } == starter_hashes

                    replayed_restore = hosting.restore(
                        identity_actor,
                        app_id,
                        1,
                        2,
                        "mcp-customers-restore",
                        created_text,
                    )
                    assert replayed_restore.replayed is True
                    assert replayed_restore.version == 3

                    restored_inventory = structured(await session.call_tool(
                        "get_app",
                        {
                            "app_id": app_id,
                            "source": {
                                "kind": "inventory",
                                "version": 3,
                                "limit": 100,
                            },
                        },
                    ))["source"]
                    assert {
                        item["path"]: item["sha256"]
                        for item in restored_inventory["files"]
                    } == starter_hashes
                    restored_app = structured(await session.call_tool(
                        "get_app", {"app_id": app_id}
                    ))
                    assert restored_app["app"]["source_version"] == 3
                    removed_history = await session.call_tool(
                        "get_app", {"app_id": app_id, "include_history": True}
                    )
                    assert removed_history.isError

                    history = hosting.history.history(
                        identity_actor, app_id, limit=10
                    ).as_dict()["revisions"]
                    latest = history[0]
                    assert latest["version"] == 3
                    assert latest["restored_from_version"] == 1
                    assert latest["is_current"] is True

                    with database.read() as db_session:
                        assert db_session.scalar(
                            select(func.count())
                            .select_from(models.HelpDeskTicket)
                            .where(
                                models.HelpDeskTicket.workspace_id == workspace_id
                            )
                        ) == 0

        asyncio.run(scenario())
    finally:
        database.close()


async def _call(session, tool, arguments):
    reply = await session.call_tool(tool, arguments)
    assert not reply.isError, reply.content
    assert reply.structuredContent is not None
    return reply.structuredContent


@asynccontextmanager
async def _source_app(tmp_path, **overrides):
    """Exercise Streamable HTTP and publication without starting a runtime worker."""
    config = load_config(None, {
        "SOURCES_DIR": str(tmp_path / "sources"),
        "DATA_DIR": str(tmp_path / "data"),
        "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
        "DEV_TOKEN": "mcp-source-fixture",
        "DEV_EMAIL": "dev@example.com",
        "DEV_WORKSPACE_DOMAIN": "example.com",
        **overrides,
    })
    transport = build_mcp(config)
    app = FastAPI()
    app.include_router(transport.router)
    with closing(Database(tmp_path / "core.db", initialize=True)) as database:
        oauth = OAuthService(
            database, base_url=config.base_url, mcp_resource=config.mcp_resource,
            api_resource=config.api_resource,
        )
        async with (
            transport.run(database, oauth),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url=config.base_url,
                headers={"Authorization": f"Bearer {config.dev_token}"},
            ) as client,
            streamable_http_client(config.mcp_resource, http_client=client) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            now = stamp(datetime.now(UTC))
            created = await _call(session, "create_app", {
                "name": "inline-source", "request_id": "create-source", "request_created_at": now,
            })
            yield database, session, {"app_id": created["app"]["id"], "request_created_at": now}


def _serialized_size(arguments):
    return len(
        json.dumps(arguments, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )


def _publication_counts(database, app_id):
    """Count submissions, revisions and app operations, including app creation."""
    with database.read() as session:
        return tuple(
            session.scalar(select(func.count()).select_from(model).where(model.app_id == app_id))
            for model in (models.SubmissionOperation, models.AppRevision, models.AppOperation)
        )


@pytest.mark.parametrize("override", [False, True], ids=["default", "128-kib-override"])
def test_mcp_customers_full_update_with_binary_asset(tmp_path, override):
    async def scenario():
        env = {"SOURCE_TOOL_INPUT_BYTES": "131072"} if override else {}
        async with _source_app(tmp_path, **env) as (database, session, target):
            app_id = target["app_id"]
            first = await _call(session, "deploy_app", {
                **target, "base_version": 0, "request_id": "publish-customers", "starter": "customers",
            })
            assert first["version"] == 1
            source = files_for("customers")
            asset_path = "cmd/app/static/sample.bin"
            asset = bytes(range(256)) * 64 + bytes(reversed(range(256))) * 64
            update = {
                **target, "base_version": 1, "request_id": "publish-customers-update",
                "files": [
                    {"path": path, "encoding": "utf8", "content": content.decode("utf-8")}
                    for path, content in source.items()
                ] + [{
                    "path": asset_path, "encoding": "base64",
                    "content": base64.b64encode(asset).decode("ascii"),
                }],
            }
            assert 128 << 10 < _serialized_size(update) < 1 << 20
            if override:
                listed = await _call(session, "list_apps", {})
                assert listed["transfer_capabilities"]["limits"]["tool_input_bytes"] == 128 << 10
                assert (await session.call_tool("deploy_app", update)).isError
                assert _publication_counts(database, app_id) == (1, 1, 2)
                return

            published = await _call(session, "deploy_app", update)
            assert published["version"] == 2
            assert published["deployment_requested"] is True
            assert published["replayed"] is False
            replay = await _call(session, "deploy_app", update)
            assert replay["replayed"] is True
            for key in ("version", "submission_id", "deployment_operation_id"):
                assert replay[key] == published[key]

            stale = {**update, "request_id": "publish-customers-stale"}
            assert (await session.call_tool("deploy_app", stale)).isError
            assert _publication_counts(database, app_id) == (2, 2, 3)
            operation = (await _call(session, "get_app", {
                "app_id": app_id, "operation_id": published["deployment_operation_id"],
            }))["operation"]
            assert operation["kind"] == "deploy"
            assert operation["source_version"] == published["version"]
            assert operation["state"] == "queued"

            inventory = (await _call(session, "get_app", {
                "app_id": app_id, "source": {"kind": "inventory", "version": 2},
            }))["source"]
            assert inventory["complete"] is True
            assert {item["path"]: item["sha256"] for item in inventory["files"]} == {
                path: hashlib.sha256(content).hexdigest()
                for path, content in {**source, asset_path: asset}.items()
            }

            query = {
                "kind": "file", "version": 2, "path": asset_path, "max_bytes": len(asset),
            }
            first_range = (await _call(session, "get_app", {
                "app_id": app_id, "source": query,
            }))["file"]
            assert first_range["encoding"] == "base64"
            next_offset = first_range["next_offset"]
            assert next_offset == 16 << 10
            assert first_range["eof"] is False
            last_range = (await _call(session, "get_app", {
                "app_id": app_id, "source": {
                    **query, "offset": next_offset,
                    "stored_sha256": first_range["stored_sha256"],
                },
            }))["file"]
            assert last_range["encoding"] == "base64"
            assert last_range["eof"] is True
            assert base64.b64decode(first_range["content"]) == asset[:next_offset]
            assert base64.b64decode(last_range["content"]) == asset[next_offset:]

    asyncio.run(scenario())


def test_mcp_deploy_serialized_input_boundary(tmp_path):
    async def scenario():
        async with _source_app(tmp_path) as (database, session, target):
            def arguments(request_id, base_version, size):
                padding = {"path": "padding.txt", "content": 'A "café"\n', "encoding": "utf8"}
                args = {
                    **target, "base_version": base_version, "request_id": request_id,
                    "files": [
                        {"path": "Dockerfile", "content": "FROM scratch\n", "encoding": "utf8"},
                        padding,
                    ],
                }
                padding["content"] += "x" * (size - _serialized_size(args))
                assert _serialized_size(args) == size
                return args

            limit = 1 << 20
            exact = arguments("publish-at-limit", 0, limit)
            published = await _call(session, "deploy_app", exact)
            assert published["version"] == 1
            assert published["deployment_requested"] is True
            assert _publication_counts(database, target["app_id"]) == (1, 1, 2)

            oversized = arguments("publish-over-limit", 1, limit + 1)
            assert (await session.call_tool("deploy_app", oversized)).isError
            assert _publication_counts(database, target["app_id"]) == (1, 1, 2)

    asyncio.run(scenario())
