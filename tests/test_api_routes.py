"""Public API adapter contracts: bearer scope, error shape and app projections."""

import hashlib
import json
from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from easley_core.api_routes import router
from easley_core.apps.hosting import prepare_hosting
from easley_core.audit import project_history
from easley_core.config import load_config
from easley_core.gateway import serving_decision
from easley_core.identity.credentials import hash_secret, stamp
from easley_core.identity.oauth import OAuthService
from easley_core.identity.protocol_routes import router as protocol_router
from easley_core.store import models
from easley_core.store.database import Database

BASE = datetime.now(UTC).replace(microsecond=0)


def config(root=None):
    env = {
        "EASLEY_ENV": "dev",
        "BASE_URL": "http://localhost:8080",
        "SITE_DOMAIN": "lvh.me",
        "SITE_PORT": "8080",
    }
    if root is not None:
        env.update({
            "DB_PATH": str(root / "api.db"),
            "SOURCES_DIR": str(root / "sources"),
            "DATA_DIR": str(root / "data"),
            "SUBMISSIONS_DIR": str(root / "submissions"),
        })
    return load_config(None, env)


def token(db, cfg, user_id, scope):
    plain = "token-" + scope.replace(":", "-") + "-" + str(user_id)
    with db.write() as session:
        client = session.get(models.OAuthClient, "fixture-client")
        if client is None:
            session.add(models.OAuthClient(
                id="fixture-client",
                redirect_uris="[]",
                created_at=stamp(BASE),
            ))
        session.add(models.OAuthToken(
            token_hash=hash_secret(plain),
            family_id="fixture-family",
            kind="access",
            user_id=user_id,
            client_id="fixture-client",
            resource=cfg.api_resource,
            scope=scope,
            expires_at=stamp(BASE + timedelta(days=1)),
            revoked_at=None,
            created_at=stamp(BASE),
        ))
    return plain


def seed(db):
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
        creator = models.User(
            email="creator@example.com",
            workspace_id=workspace.id,
            created_at=stamp(BASE),
        )
        member = models.User(
            email="member@example.com",
            workspace_id=workspace.id,
            created_at=stamp(BASE),
        )
        session.add_all([creator, member])
        session.flush()
        return workspace.id, creator.id, member.id


def application(database, cfg, hosting=None):
    app = FastAPI()
    app.state.database = database
    app.state.config = cfg
    app.state.oauth = OAuthService(
        database,
        base_url=cfg.base_url,
        api_resource=cfg.api_resource,
        mcp_resource=cfg.mcp_resource,
    )
    if hosting is not None:
        app.state.hosting = hosting
    app.include_router(protocol_router)
    app.include_router(router)
    return app


def bearer(value):
    return {"Authorization": "Bearer " + value}


def create_body(name, request_id):
    return {
        "name": name,
        "request_id": request_id,
        "request_created_at": BASE.isoformat().replace("+00:00", "Z"),
    }


def test_api_bearer_scope_methods_and_error_envelopes(tmp_path):
    database = Database(tmp_path / "api.db", initialize=True)
    try:
        cfg = config()
        workspace_id, creator_id, _ = seed(database)
        with database.write() as session:
            session.add(models.WorkspacePolicy(
                workspace_id=workspace_id, scope="standard", join_mode="email",
                admitted_domain=None, custom_domains_enabled=1, revision=1,
            ))
        use = token(database, cfg, creator_id, "apps:use")
        read = token(database, cfg, creator_id, "apps:read")
        manage = token(database, cfg, creator_id, "apps:manage")
        with TestClient(application(database, cfg)) as client:
            response = client.get("/api/v1/capabilities")
            assert response.status_code == 401
            assert "resource_metadata=" in response.headers["www-authenticate"]
            error = response.json()["error"]
            assert error["code"] == "unauthorized"
            assert error["retryable"] is False
            assert error["request_id"] == response.headers["x-request-id"]

            me = client.get("/api/v1/me", headers=bearer(use))
            assert me.status_code == 200
            assert me.json()["workspace"]["kind"] == "domain"
            assert me.json()["workspace"]["domain"] == ""

            capabilities = client.get("/api/v1/capabilities", headers=bearer(use))
            assert capabilities.status_code == 200
            body = capabilities.json()
            assert body["api_version"] == "v1"
            assert body["scopes"] == ["apps:read", "apps:manage", "apps:use"]
            assert body["features"] == {
                "operation_history": True,
                "staged_file_reads": True,
            }
            assert body["limits"]["max_files"] == 5000
            assert body["limits"]["max_file_bytes"] == 2 << 20
            assert body["limits"]["max_upload_chunk_bytes"] == 16384
            assert body["audience"] == cfg.api_resource

            denied = client.get("/api/v1/apps", headers=bearer(use))
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "insufficient_scope"
            assert 'scope="apps:read"' in denied.headers["www-authenticate"]

            denied = client.post(
                "/api/v1/apps",
                headers=bearer(read),
                json=create_body("first-app", "create-first"),
            )
            assert denied.status_code == 403
            assert 'scope="apps:manage"' in denied.headers["www-authenticate"]

            source_denied = client.get(
                "/api/v1/apps/app_0123456789abcdef0123456789abcdef/source",
                headers=bearer(use),
            )
            assert source_denied.status_code == 403
            assert source_denied.json()["error"]["code"] == "insufficient_scope"

            operations_denied = client.get(
                "/api/v1/apps/app_0123456789abcdef0123456789abcdef/operations",
                headers=bearer(use),
            )
            assert operations_denied.status_code == 403
            assert operations_denied.json()["error"]["code"] == "insufficient_scope"

            staged_denied = client.get(
                "/api/v1/submissions/op_0123456789abcdef0123456789abcdef/file"
                "?revision=0&path=Dockerfile",
                headers=bearer(read),
            )
            assert staged_denied.status_code == 403
            assert staged_denied.json()["error"]["code"] == "insufficient_scope"
            assert 'scope="apps:manage"' in staged_denied.headers["www-authenticate"]

            access_denied = client.post(
                "/api/v1/apps/app_0123456789abcdef0123456789abcdef/access",
                headers=bearer(read),
                json={},
            )
            assert access_denied.status_code == 403
            assert 'scope="apps:use"' in access_denied.headers["www-authenticate"]

            submission_denied = client.patch(
                "/api/v1/submissions/op_0123456789abcdef0123456789abcdef",
                headers=bearer(read),
                json={"expected_revision": 0, "request_id": "write-1", "changes": []},
            )
            assert submission_denied.status_code == 403
            assert 'scope="apps:manage"' in submission_denied.headers["www-authenticate"]

            missing = client.get("/api/v1/missing", headers=bearer(read))
            assert missing.status_code == 404
            assert missing.json()["error"]["code"] == "not_found"

            wrong_method = client.delete("/api/v1/apps", headers=bearer(read))
            assert wrong_method.status_code == 405
            assert wrong_method.headers["allow"] == "GET, POST"
            assert wrong_method.json()["error"]["code"] == "method_not_allowed"

            bad_limit = client.get("/api/v1/apps?limit=101", headers=bearer(read))
            assert bad_limit.status_code == 400
            assert bad_limit.json()["error"]["code"] == "invalid_request"

            long_cursor = client.get(
                "/api/v1/apps?cursor=" + "x" * 513, headers=bearer(read)
            )
            assert long_cursor.status_code == 400
            assert long_cursor.json()["error"]["code"] == "invalid_cursor"

            bad_cursor = client.get(
                "/api/v1/apps?cursor=not-a-cursor", headers=bearer(read)
            )
            assert bad_cursor.status_code == 400
            assert bad_cursor.json()["error"]["message"] == "That app cursor is invalid."

            unsupported = client.post(
                "/api/v1/apps",
                headers={**bearer(manage), "Content-Type": "text/plain"},
                content="{}",
            )
            assert unsupported.status_code == 415
            assert unsupported.json()["error"]["code"] == "unsupported_media_type"

            unknown_field = client.post(
                "/api/v1/apps",
                headers=bearer(manage),
                json={**create_body("first-app", "create-first"), "public": True},
            )
            assert unknown_field.status_code == 400
            assert (
                unknown_field.json()["error"]["message"]
                == "The request body is not valid JSON for this endpoint."
            )

            with database.read() as session:
                assert session.scalar(
                    select(func.count()).select_from(models.App)
                ) == 0
    finally:
        database.close()


def test_api_create_visibility_lifecycle_and_operation_projection(tmp_path):
    database = Database(tmp_path / "api.db", initialize=True)
    try:
        cfg = config(tmp_path)
        workspace_id, creator_id, member_id = seed(database)
        hosting = prepare_hosting(database, cfg)
        creator = token(database, cfg, creator_id, "apps:manage")
        member = token(database, cfg, member_id, "apps:manage")
        member_read = token(database, cfg, member_id, "apps:read")
        creator_use = token(database, cfg, creator_id, "apps:use")
        with database.write() as session:
            other_workspace = models.Workspace(
                kind="domain",
                domain="other.test",
                name="Other",
                owner_email="",
                host="other",
                plan="free",
                created_at=stamp(BASE),
                name_key="other",
                app_limit=None,
                member_limit=None,
                limits_revision=0,
            )
            session.add(other_workspace)
            session.flush()
            outsider = models.User(
                email="outsider@other.test",
                workspace_id=other_workspace.id,
                created_at=stamp(BASE),
            )
            session.add(outsider)
            session.flush()
            outsider_id = outsider.id
        outsider = token(database, cfg, outsider_id, "apps:manage")
        with TestClient(application(database, cfg, hosting)) as client:
            created = client.post(
                "/api/v1/apps",
                headers=bearer(creator),
                json=create_body("first-app", "create-first"),
            )
            assert created.status_code == 201
            app = created.json()
            app_id = app["app_id"]
            assert created.headers["location"] == "/api/v1/apps/" + app_id
            assert app["status"] == "empty"
            assert app["availability"] == "pending"
            assert app["source_version"] == 0
            assert app["public"] is False
            assert app["domains"] == []
            assert app["can_manage"] is True
            assert app["can_delete"] is True

            replay = client.post(
                "/api/v1/apps",
                headers=bearer(creator),
                json=create_body("first-app", "create-first"),
            )
            assert replay.status_code == 201
            assert replay.json()["app_id"] == app_id

            reused = client.post(
                "/api/v1/apps",
                headers=bearer(creator),
                json=create_body("other-app", "create-first"),
            )
            assert reused.status_code == 409
            assert reused.json()["error"]["code"] == "request_id_reused"

            begun = client.post(
                "/api/v1/apps/" + app_id + "/submissions",
                headers=bearer(creator),
                json={
                    "mode": "full",
                    "base_version": 0,
                    "request_id": "begin-file",
                    "request_created_at": BASE.isoformat().replace("+00:00", "Z"),
                },
            )
            assert begun.status_code == 201
            submission_id = begun.json()["submission_id"]
            revision = begun.json()["submission_revision"]
            submission_url = f"/api/v1/submissions/{submission_id}"
            file_url = f"{submission_url}/file"
            creator_headers = bearer(creator)
            dockerfile = "FROM scratch\n"
            written = client.patch(
                submission_url,
                headers=creator_headers,
                json={
                    "expected_revision": revision,
                    "request_id": "write-file",
                    "changes": [{
                        "type": "put_file",
                        "path": "Dockerfile",
                        "encoding": "utf8",
                        "content": dockerfile,
                    }],
                },
            )
            assert written.status_code == 200
            revision = written.json()["submission_revision"]
            expected_sha = hashlib.sha256(dockerfile.encode()).hexdigest()
            file_query = {"revision": revision, "path": "Dockerfile"}
            staged = client.get(file_url, params=file_query, headers=creator_headers)
            assert staged.status_code == 200
            staged_body = staged.json()
            assert staged_body["submission_id"] == submission_id
            assert staged_body["submission_revision"] == revision
            assert staged_body["source_scope"] == "staged"
            assert staged_body["pending"] is False
            assert staged_body["file"]["content"] == dockerfile
            assert staged_body["file"]["encoding"] == "utf8"
            assert staged_body["file"]["stored_size"] == len(dockerfile)
            assert staged_body["file"]["stored_sha256"] == expected_sha
            assert staged_body["file"]["eof"] is True

            ranged = client.get(
                file_url, params={**file_query, "max_bytes": 4}, headers=creator_headers,
            )
            assert ranged.status_code == 200
            assert ranged.json()["file"]["content"] == "FROM"
            assert ranged.json()["file"]["eof"] is False
            continuation = {**file_query, "offset": ranged.json()["file"]["next_offset"]}
            for digest, code, error in (
                ("", 400, "invalid_request"),
                ("0" * 64, 409, "source_changed"),
            ):
                invalid_range = client.get(
                    file_url, params={**continuation, "stored_sha256": digest}, headers=creator_headers,
                )
                assert invalid_range.status_code == code
                assert invalid_range.json()["error"]["code"] == error
            continued = client.get(
                file_url, params={**continuation, "stored_sha256": expected_sha}, headers=creator_headers,
            )
            assert continued.status_code == 200
            assert continued.json()["file"]["content"] == " scratch\n"
            assert continued.json()["file"]["eof"] is True

            opened = client.patch(
                submission_url,
                headers=creator_headers,
                json={
                    "expected_revision": revision,
                    "request_id": "open-replacement",
                    "changes": [
                        {"type": "open_file", "path": "Dockerfile"},
                        {"type": "open_file", "path": "index.html"},
                    ],
                },
            )
            assert opened.status_code == 200
            newer_file_query = {**file_query, "revision": opened.json()["submission_revision"]}
            pending = client.get(file_url, params=newer_file_query, headers=creator_headers)
            assert pending.status_code == 200
            assert pending.json()["pending"] is True
            assert pending.json()["file"]["content"] == dockerfile
            assert pending.json()["file"]["stored_sha256"] == expected_sha

            for query, code, error in (
                (file_query, 409, "submission_revision_conflict"),
                ({**newer_file_query, "path": "missing.txt"}, 404, "file_not_found"),
                ({**newer_file_query, "path": "index.html"}, 409, "file_incomplete"),
                ({"path": "Dockerfile"}, 400, "invalid_request"),
            ):
                denied_read = client.get(file_url, params=query, headers=creator_headers)
                assert denied_read.status_code == code
                assert denied_read.json()["error"]["code"] == error
            other_member = client.get(
                file_url, params=newer_file_query, headers=bearer(member),
            )
            assert other_member.status_code == 404
            assert other_member.json()["error"]["code"] == "operation_not_found"

            second = client.post(
                "/api/v1/apps",
                headers=bearer(creator),
                json=create_body("second-app", "create-second"),
            ).json()
            retry = client.post(
                "/api/v1/apps/" + second["app_id"] + "/retry",
                headers=bearer(creator),
                json={
                    "expected_revision": 0,
                    "request_id": "retry-empty",
                    "request_created_at": BASE.isoformat().replace("+00:00", "Z"),
                },
            )
            assert retry.status_code == 409
            assert retry.json()["error"]["code"] == "version_conflict"

            listed = client.get("/api/v1/apps", headers=bearer(creator))
            assert listed.status_code == 200
            page = listed.json()
            assert len(page["apps"]) == 2
            assert page["workspace"]["app_quota"] == {
                "limit": 3,
                "used": 2,
                "remaining": 1,
            }

            denied = client.put(
                "/api/v1/apps/" + app_id + "/visibility",
                headers=bearer(member),
                json={"public": True, "expected_revision": 0},
            )
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "not_creator"

            public = client.put(
                "/api/v1/apps/" + app_id + "/visibility",
                headers=bearer(creator),
                json={"public": True, "expected_revision": 0},
            )
            assert public.status_code == 200
            assert public.json()["public"] is True
            assert public.json()["control_revision"] == 1

            stale = client.put(
                "/api/v1/apps/" + app_id + "/visibility",
                headers=bearer(creator),
                json={"public": False, "expected_revision": 0},
            )
            assert stale.status_code == 409
            assert stale.json()["error"]["code"] == "version_conflict"

            start = client.post(
                "/api/v1/apps/" + app_id + "/start",
                headers=bearer(creator),
                json={
                    "expected_revision": 1,
                    "request_id": "start-first",
                    "request_created_at": BASE.isoformat().replace("+00:00", "Z"),
                },
            )
            assert start.status_code == 202
            operation = start.json()
            assert operation["kind"] == "start"
            assert operation["state"] == "queued"
            assert operation["stage"] == "start"
            assert operation["poll_after_ms"] == 5000
            assert start.headers["location"] == (
                "/api/v1/apps/" + app_id + "/operations/" + str(operation["id"])
            )

            start_replay = client.post(
                "/api/v1/apps/" + app_id + "/start",
                headers=bearer(creator),
                json={
                    "expected_revision": 1,
                    "request_id": "start-first",
                    "request_created_at": BASE.isoformat().replace("+00:00", "Z"),
                },
            )
            assert start_replay.status_code == 202
            assert start_replay.json()["id"] == operation["id"]

            polled = client.get(
                "/api/v1/apps/" + app_id + "/operations/" + str(operation["id"]),
                headers=bearer(creator),
            )
            assert polled.status_code == 200
            assert polled.json()["id"] == operation["id"]

            with database.write() as session:
                custom_operation = models.AppOperation(
                    app_id=app_id,
                    workspace_id=workspace_id,
                    actor_id=creator_id,
                    kind="retry",
                    source_version=2,
                    control_revision=1,
                    state="failed",
                    stage="internal-host-stage",
                    detail="/var/lib/easley/secret",
                    logs="raw build log /srv/easley",
                    stages=json.dumps([
                        {
                            "name": "internal-host-stage",
                            "started_at": BASE.isoformat().replace("+00:00", "Z"),
                            "duration_ms": 5,
                            "outcome": "completed",
                        },
                        {
                            "name": "build",
                            "started_at": BASE.isoformat().replace("+00:00", "Z"),
                            "duration_ms": 7,
                            "outcome": "failed",
                        },
                    ]),
                    request_hash="custom-retry-hash",
                    request_fingerprint="custom-retry-fingerprint",
                    request_created_at=BASE.isoformat().replace("+00:00", "Z"),
                    submission_id="",
                    result_metadata="",
                    created_at=stamp(BASE + timedelta(seconds=10)),
                    started_at=stamp(BASE + timedelta(seconds=10)),
                    updated_at=stamp(BASE + timedelta(seconds=11)),
                    finished_at=stamp(BASE + timedelta(seconds=12)),
                )
                session.add(custom_operation)
                session.flush()
                custom_operation_id = custom_operation.id

            listed_operations = client.get(
                "/api/v1/apps/" + app_id + "/operations",
                headers=bearer(member_read),
            )
            assert listed_operations.status_code == 200
            operations_body = listed_operations.json()
            assert operations_body["app_id"] == app_id
            ordered_ids = [row["id"] for row in operations_body["operations"]]
            assert ordered_ids[0] == custom_operation_id
            assert ordered_ids[1] == operation["id"]
            assert len(ordered_ids) == 3
            create_operation_id = ordered_ids[2]
            assert "next_before_operation_id" not in operations_body
            custom_row = operations_body["operations"][0]
            assert custom_row["kind"] == "retry"
            assert custom_row["state"] == "failed"
            assert custom_row["source_version"] == 2
            assert "stage" not in custom_row
            assert [stage["name"] for stage in custom_row["stages"]] == ["build"]
            assert custom_row["detail"] == "Easley could not build this release."
            assert "internal-host-stage" not in listed_operations.text
            assert "/var/lib/easley/secret" not in listed_operations.text
            assert "raw build log" not in listed_operations.text

            exact_custom = client.get(
                "/api/v1/apps/" + app_id + "/operations/" + str(custom_operation_id),
                headers=bearer(member_read),
            )
            assert exact_custom.status_code == 200
            assert exact_custom.json() == custom_row

            page_one = client.get(
                "/api/v1/apps/" + app_id + "/operations?limit=1",
                headers=bearer(member_read),
            )
            assert page_one.status_code == 200
            assert [row["id"] for row in page_one.json()["operations"]] == [
                custom_operation_id,
            ]
            assert page_one.json()["next_before_operation_id"] == custom_operation_id
            page_two = client.get(
                "/api/v1/apps/" + app_id + "/operations",
                params={
                    "before_operation_id": page_one.json()["next_before_operation_id"],
                    "limit": 2,
                },
                headers=bearer(member_read),
            )
            assert page_two.status_code == 200
            assert [row["id"] for row in page_two.json()["operations"]] == [
                operation["id"],
                create_operation_id,
            ]
            assert "next_before_operation_id" not in page_two.json()
            for raw_cursor in ("abc", "0", "-1", str(1 << 63), "9" * 100):
                bad_cursor = client.get(
                    "/api/v1/apps/" + app_id + "/operations",
                    params={"before_operation_id": raw_cursor},
                    headers=bearer(member_read),
                )
                assert bad_cursor.status_code == 400
                assert bad_cursor.json()["error"]["code"] == "invalid_request"
            bad_limit = client.get(
                "/api/v1/apps/" + app_id + "/operations?limit=101",
                headers=bearer(member_read),
            )
            assert bad_limit.status_code == 400
            assert bad_limit.json()["error"]["code"] == "invalid_request"
            denied_use = client.get(
                "/api/v1/apps/" + app_id + "/operations",
                headers=bearer(creator_use),
            )
            assert denied_use.status_code == 403
            assert denied_use.json()["error"]["code"] == "insufficient_scope"
            cross_workspace = client.get(
                "/api/v1/apps/" + app_id + "/operations",
                headers=bearer(outsider),
            )
            assert cross_workspace.status_code == 404
            assert cross_workspace.json()["error"]["code"] == "app_not_found"
            bad_operation_id = client.get(
                "/api/v1/apps/" + app_id + "/operations/" + str(1 << 63),
                headers=bearer(member_read),
            )
            assert bad_operation_id.status_code == 400
            assert bad_operation_id.json()["error"]["code"] == "invalid_request"

            invalid = client.get(
                "/api/v1/apps/" + app_id + "/operations/nope",
                headers=bearer(creator),
            )
            assert invalid.status_code == 400
            assert invalid.json()["error"]["code"] == "invalid_request"

            running_app = {
                "desired": "running",
                "state": "running",
                "current_version": 2,
                "active_version": 1,
                "digest": "b" * 64,
                "active_digest": "a" * 64,
                "port": 21000,
                "runtime_outcome": "verified",
            }
            availability_cases = (
                ({}, "running"),
                ({"runtime_outcome": "mismatch"}, "unavailable"),
                ({"desired": "stopped", "state": "stopped"}, "stopped"),
                ({"state": "starting"}, "pending"),
                ({"state": "failed"}, "failed"),
                ({"active_version": 3}, "failed"),
                ({"active_version": 0, "active_digest": "", "port": 0}, "unavailable"),
            )
            for overrides, expected_availability in availability_cases:
                fields = {**running_app, **overrides}
                with database.write() as session:
                    row = session.get(models.App, app_id)
                    for name, value in fields.items():
                        setattr(row, name, value)
                    decision_outcome = serving_decision(row).outcome
                read_app = client.get(
                    "/api/v1/apps/" + app_id,
                    headers=bearer(member_read),
                )
                assert read_app.status_code == 200
                assert decision_outcome == expected_availability
                assert read_app.json()["availability"] == expected_availability
                assert read_app.json()["status"] == fields["state"]
                assert read_app.json()["source_version"] == fields["current_version"]
                assert read_app.json()["active_version"] == fields["active_version"]
            with database.write() as session:
                row = session.get(models.App, app_id)
                row.desired = "running"
                row.state = "running"
                row.current_version = 0
                row.active_version = 0
                row.digest = ""
                row.active_digest = ""
                row.port = 0
                row.runtime_outcome = "verified"
            empty_read = client.get(
                "/api/v1/apps/" + app_id,
                headers=bearer(member_read),
            )
            assert empty_read.status_code == 200
            assert empty_read.json()["status"] == "empty"
            assert empty_read.json()["availability"] == "pending"
        with database.read() as session:
            events = list(session.scalars(
                select(models.WorkspaceAdminEvent).order_by(models.WorkspaceAdminEvent.id)
            ))
            assert [event.action for event in events] == [
                "app_created", "app_created", "app_visibility_changed", "app_start_requested",
            ]
            assert all(event.actor_id == creator_id for event in events)
            started = project_history(events[-1], "creator@example.com")
            assert started["detail"] == f"{app_id}, operation {operation['id']}"
            assert (started["app_id"], started["operation_id"], started["source"]) == (
                app_id, operation["id"], "api",
            )
            visibility = project_history(events[-2], "creator@example.com")
            assert visibility["before"] == {"public": False}
            assert visibility["after"] == {"public": True}
    finally:
        database.close()


def test_api_start_waits_for_deployment_to_finish(tmp_path, core_sample):
    path = tmp_path / "api.db"
    path.write_bytes((core_sample / "core.db").read_bytes())
    database = Database(path)
    try:
        cfg = config()
        with database.read() as session:
            app = session.scalar(select(models.App).where(models.App.name == "acme-portal"))
            deployment_id = session.scalar(
                select(models.AppOperation.id)
                .where(
                    models.AppOperation.app_id == app.id,
                    models.AppOperation.kind == "deploy",
                    models.AppOperation.source_version == app.current_version,
                )
                .order_by(models.AppOperation.id.desc())
                .limit(1)
            )
        url = f"/api/v1/apps/{app.id}"
        headers = bearer(token(database, cfg, app.creator_id, "apps:manage"))
        start = {
            "expected_revision": app.control_revision,
            "request_id": "start-after-deploy",
            "request_created_at": stamp(BASE),
        }
        with TestClient(application(database, cfg), headers=headers) as client:
            for state, stage in (("queued", "deploy"), ("running", "verify")):
                with database.write() as session:
                    row = session.get(models.App, app.id)
                    row.runtime_outcome = "unknown"
                    deployment = session.get(models.AppOperation, deployment_id)
                    deployment.state = state
                    deployment.stage = stage
                    deployment.finished_at = None
                response = client.get(url)
                assert response.status_code == 200
                view = response.json()
                assert view["availability"] == "unavailable"
                assert view["operation"]["state"] == state
                assert view["can_start"] is False
                blocked = client.post(f"{url}/start", json=start)
                assert blocked.status_code == 409
                assert blocked.json()["error"]["code"] == "lifecycle_busy"

            with database.write() as session:
                deployment = session.get(models.AppOperation, deployment_id)
                deployment.state = "failed"
                deployment.stage = "failed"
                deployment.finished_at = stamp(BASE)
            response = client.get(url)
            assert response.status_code == 200
            assert response.json()["can_start"] is True
            assert client.post(f"{url}/start", json=start).status_code == 202
    finally:
        database.close()


def test_api_submission_capacity_and_lost_reply_replay(tmp_path):
    from easley_core.apps.submissions import _reserve_for

    database = Database(tmp_path / "api.db", initialize=True)
    try:
        cfg = config(tmp_path)
        workspace_id, creator_id, _ = seed(database)
        hosting = prepare_hosting(database, cfg)
        creator = token(database, cfg, creator_id, "apps:manage")
        reserved, _ = _reserve_for("full", hosting.submissions._limits)
        measurements = []
        state = {"available": reserved - 1}

        def measure():
            measurements.append(state["available"])
            value = state["available"]
            if isinstance(value, BaseException):
                raise value
            return value

        hosting.submissions._available_bytes = measure
        created_at = BASE.isoformat().replace("+00:00", "Z")

        def begin(client, app_id, request_id, mode="full", base_version=0):
            return client.post(
                "/api/v1/apps/" + app_id + "/submissions",
                headers=bearer(creator),
                json={
                    "mode": mode,
                    "base_version": base_version,
                    "request_id": request_id,
                    "request_created_at": created_at,
                },
            )

        with TestClient(application(database, cfg, hosting)) as client:
            created = client.post(
                "/api/v1/apps",
                headers=bearer(creator),
                json=create_body("space-app", "create-space"),
            )
            assert created.status_code == 201
            app_id = created.json()["app_id"]
            with database.read() as session:
                before = session.scalar(
                    select(func.count()).select_from(models.SubmissionOperation)
                ) or 0

            short = begin(client, app_id, "api-full-short")
            assert short.status_code == 503
            error = short.json()["error"]
            assert error["code"] == "staging_unavailable"
            assert error["retryable"] is True
            assert "Easley cannot stage that change right now" in error["message"]
            with database.read() as session:
                assert session.scalar(
                    select(func.count()).select_from(models.SubmissionOperation)
                ) == before

            state["available"] = reserved
            accepted = begin(client, app_id, "api-full-ok")
            assert accepted.status_code == 201, accepted.text
            body = accepted.json()
            assert body["replayed"] is False
            assert len(measurements) == 2
            submission_id = body["submission_id"]

            state["available"] = OSError("private /var/lib/easley staging")
            measured = len(measurements)
            replay = begin(client, app_id, "api-full-ok")
            assert replay.status_code == 201, replay.text
            assert replay.json()["submission_id"] == submission_id
            assert replay.json()["replayed"] is True
            assert len(measurements) == measured
            assert "private" not in replay.text
            with database.read() as session:
                assert session.scalar(
                    select(func.count()).select_from(models.SubmissionOperation)
                ) == before + 1

            with database.write() as session:
                session.get(models.App, app_id).current_version = 1
            state["available"] = 2 * reserved - 1
            incremental = begin(
                client,
                app_id,
                "api-incremental-short",
                mode="incremental",
                base_version=1,
            )
            assert incremental.status_code == 503
            assert incremental.json()["error"]["code"] == "staging_unavailable"
            with database.read() as session:
                assert session.scalar(
                    select(func.count()).select_from(models.SubmissionOperation)
                ) == before + 1
                app = session.get(models.App, app_id)
                assert app.current_version == 1
    finally:
        database.close()
