"""Verify block manifests and run a published starter without a listener."""

import asyncio
import hashlib
import json
import subprocess
import sys

import httpx
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select

from easley_core.apps.executor import VerifiedRelease
from easley_core.audit import project_history
from easley_core.config import load_config
from easley_core.identity.credentials import stamp, utcnow
from easley_core.server import create_app
from easley_core.starters import (
    DEFAULT_SELECTION,
    customers_files,
    customers_versions,
    files,
    files_for,
)
from easley_core.store.models import App, AppOperation, WorkspaceAdminEvent


def _assert_manifest(block, version, files):
    manifest = json.loads(files["manifest.json"])
    assert manifest["block"] == block
    assert manifest["version"] == version
    assert manifest["files"] == [
        {"path": path, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
        for path, content in sorted(files.items()) if path != "manifest.json"
    ]


def test_versioned_customers_manifests_match_the_packaged_files():
    assert "1.2.0" in customers_versions()
    required = {"README.md", "LICENSE.txt", "workspace-api.js", "customers/index.html"}
    for version in customers_versions():
        files = customers_files(version)
        assert required <= files.keys()
        _assert_manifest("customers", version, files)


_RUN_WITHOUT_SOCKET = """
import http.server
import io
import runpy


class Connection:
    def __init__(self):
        self.output = bytearray()

    def makefile(self, *args):
        return io.BytesIO(b"GET /healthz HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n")

    def sendall(self, data):
        self.output.extend(data)

    def settimeout(self, seconds):
        pass


class LocalHTTP:
    def __init__(self, address, handler):
        assert address in (("", 5000), ("0.0.0.0", 5000)), address
        self.server_address = address
        self.handler = handler

    def serve_forever(self):
        connection = Connection()
        self.handler(connection, ("127.0.0.1", 1024), self)
        headers, body = bytes(connection.output).split(b"\\r\\n\\r\\n", 1)
        assert headers.startswith(b"HTTP/1.1 200 "), headers
        assert body == b"ok", body

    def server_close(self):
        pass


http.server.ThreadingHTTPServer = LocalHTTP
runpy.run_path("cmd/app/main.py", run_name="__main__")
"""


@pytest.mark.parametrize("selection", ["python", "customers"])
def test_published_starter_runs_and_becomes_active(tmp_path, selection):
    config = load_config(None, {
        "BASE_URL": "http://localhost:8080",
        "DB_PATH": str(tmp_path / "core.db"),
        "SOURCES_DIR": str(tmp_path / "sources"),
        "DATA_DIR": str(tmp_path / "data"),
        "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
        "DEV_TOKEN": "starter-contract-fixture",
        "DEV_EMAIL": "dev@example.com",
        "DEV_WORKSPACE_DOMAIN": "example.com",
    })
    expected = files_for(selection)
    if selection == "python":
        assert DEFAULT_SELECTION == selection
        assert files() == expected

    class Provider:
        def deploy(self, work, cancel):
            assert not cancel.is_set()
            for path, content in expected.items():
                assert (work.snapshot / path).read_bytes() == content
            work.before_stage("deploy")
            subprocess.run(
                [sys.executable, "-c", _RUN_WITHOUT_SOCKET],
                cwd=work.snapshot,
                env={"PORT": "5000", "DATA_DIR": config.data_dir, "PYTHONDONTWRITEBYTECODE": "1"},
                check=True,
                timeout=5,
            )
            with app.state.database.write() as session:
                session.get(App, work.app_id).port = 21000
            return VerifiedRelease(
                work.app_id, work.version, work.digest, "starter-image", "starter-container", 21000,
            )

    app = create_app(config, app_provider=Provider())

    async def run():
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url=config.base_url,
                headers={"Authorization": f"Bearer {config.dev_token}"},
            ) as client,
            streamable_http_client(config.mcp_resource, http_client=client) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()

            async def call(tool, arguments):
                reply = await session.call_tool(tool, arguments)
                assert not reply.isError, reply.content
                return reply.structuredContent

            now = stamp(utcnow())
            created = await call("create_app", {
                "name": selection, "request_id": "create-starter", "request_created_at": now,
            })
            app_id = created["app"]["id"]
            published = await call("deploy_app", {
                "app_id": app_id, "base_version": 0, "starter": selection,
                "request_id": "publish-starter", "request_created_at": now,
            })
            operation_id = published["deployment_operation_id"]
            async with asyncio.timeout(5):
                while True:
                    with app.state.database.read() as state:
                        operation = state.get(AppOperation, operation_id)
                    if operation.finished_at is not None:
                        break
                    await asyncio.sleep(0.02)
            current = await call("get_app", {"app_id": app_id, "operation_id": operation_id})
            assert current["operation"]["state"] == "completed"
            assert current["app"]["availability"] == "running"
            assert current["app"]["active_version"] == 1
            with app.state.database.read() as state:
                events = state.scalars(select(WorkspaceAdminEvent).where(
                    WorkspaceAdminEvent.action.in_(("app_source_published", "app_deploy_finished")),
                ).order_by(WorkspaceAdminEvent.id)).all()
                accepted, finished = [project_history(event, config.dev_email) for event in events]
            assert accepted["source"] == "mcp"
            assert (accepted["outcome"], finished["outcome"]) == ("accepted", "completed")
            assert accepted["operation_id"] == finished["operation_id"] == operation_id
            assert accepted["source_version"] == finished["source_version"] == published["version"]

    asyncio.run(run())
