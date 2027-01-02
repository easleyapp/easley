"""Operator admin writes: allowlist, CSRF and revision fencing."""

from __future__ import annotations

import csv
import io
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from easley_core.apps import catalog
from easley_core.audit import audit_page, project_history, record_history
from easley_core.config import load_config
from easley_core.identity import handoff, invites, passwords, signup
from easley_core.identity.credentials import hash_secret, new_control_session, stamp
from easley_core.membership import app_handover_digest
from easley_core.server import create_app
from easley_core.store import models
from easley_core.store.database import Database


def _config(tmp_path):
    return load_config(
        None,
        {
            "EASLEY_ENV": "dev",
            "BASE_URL": "http://localhost:8080",
            "SITE_DOMAIN": "lvh.me",
            "SITE_PORT": "8080",
            "ADMIN_EMAILS": "operator@gmail.com, second-operator@example.com",
            "PUBLIC_SIGNUP_ENABLED": "false",
            "DB_PATH": str(tmp_path / "admin.db"),
            "SOURCES_DIR": str(tmp_path / "sources"),
            "DATA_DIR": str(tmp_path / "data"),
            "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
        },
    )


def _seed_sessions(database: Database) -> int:
    now = datetime.now(UTC).replace(microsecond=0)
    with database.write() as session:
        operator = session.scalars(
            select(models.User).where(models.User.email == "operator@gmail.com")
        ).one()
        second_operator = session.scalars(
            select(models.User).where(models.User.email == "second-operator@example.com")
        ).one()
        workspace = session.get(models.Workspace, operator.workspace_id)
        operator_policy = session.get(models.WorkspacePolicy, workspace.id)
        assert operator_policy.scope == "operator"
        assert operator_policy.admitted_domain is None
        assert workspace.domain is None
        assert second_operator.workspace_id == workspace.id
        assert session.get(models.AdminPassword, operator.id) is None
        workspace = models.Workspace(
            kind="domain", domain="example.org", name="example.org", name_key="example.org",
            owner_email="", host="example-org", plan="free", created_at=stamp(now),
            app_limit=None, member_limit=None, limits_revision=0,
        )
        session.add(workspace)
        session.add(models.AdminPassword(
            user_id=operator.id, password_hash="test-only", updated_at=stamp(now),
        ))
        session.flush()
        member = models.User(
            email="member@example.org",
            workspace_id=workspace.id,
            created_at=stamp(now),
        )
        session.add(member)
        personal = models.Workspace(
            kind="personal", domain=None, name="Personal Team", name_key="personal team",
            owner_email="owner@example.net", host="personal-team", plan="free",
            created_at=stamp(now), limits_revision=0,
        )
        session.add(personal)
        session.flush()
        owner = models.User(
            email=personal.owner_email, workspace_id=personal.id, created_at=stamp(now),
        )
        session.add(owner)
        session.flush()
        for user, token, csrf in (
            (operator, "operator-session", "operator-csrf"),
            (member, "member-session", "member-csrf"),
            (owner, "owner-session", "owner-csrf"),
        ):
            session.add(
                models.Session(
                    id=hash_secret(token),
                    user_id=user.id,
                    kind="app",
                    host="",
                    csrf_hash=hash_secret(csrf),
                    expires_at=stamp(now + timedelta(days=1)),
                    created_at=stamp(now),
                )
            )
        record_history(session, personal.id, operator.id, "hosting_changed", now)
        record_history(session, personal.id, owner.id, "invite_created", now - timedelta(days=15))
        return workspace.id


def test_audit_filters_share_owner_and_admin_projection(tmp_path, monkeypatch):
    config = _config(tmp_path)
    app = create_app(config)
    with TestClient(app, base_url=config.base_url, follow_redirects=False) as client:
        database = app.state.database
        member_workspace = _seed_sessions(database)
        now = datetime.now(UTC)
        with database.read() as session:
            owner = session.scalar(select(models.User).where(models.User.email == "owner@example.net"))
            member = session.scalar(select(models.User).where(models.User.email == "member@example.org"))
            operator = session.scalar(select(models.User).where(models.User.email == "operator@gmail.com"))
            owner_workspace = owner.workspace_id
            operator_workspace = operator.workspace_id
            operator_id = operator.id
            owner_id = owner.id
            member_id = member.id
        owner_actor = catalog.Actor(owner_workspace, owner_id, can_manage=True)
        app_id = catalog.create_app(database, owner_actor, "studio", "studio", now, now=now).app.id
        deleted_app = catalog.create_app(
            database, owner_actor, "archive", "archive", now, now=now,
        ).app.id
        other_app = catalog.create_app(
            database, catalog.Actor(member_workspace, member_id, can_manage=True),
            "other-app", "other-app", now, now=now,
        ).app.id
        with database.write() as session:
            session.get(models.App, deleted_app).deleted_at = stamp(now)
            for workspace, actor, time, target, source in (
                (owner_workspace, owner_id, now, app_id, "mcp"),
                (owner_workspace, owner_id, now, app_id, "api"),
                (owner_workspace, owner_id, now, deleted_app, "mcp"),
                (owner_workspace, owner_id, now - timedelta(days=1), app_id, "mcp"),
                (member_workspace, member_id, now, other_app, "mcp"),
            ):
                record_history(
                    session, workspace, actor, "app_source_published", time,
                    app_id=target, source=source, operation_id=12, source_version=2,
                )
            record_history(
                session, owner_workspace, operator_id, "member_credentials_revoked", now,
                source="dashboard", subject_user_id=owner_id,
            )
            record_history(
                session, owner_workspace, owner_id, "member_credentials_revoked", now,
                source="dashboard", subject_user_id=operator_id,
            )

        pages = {}
        render = app.state.renderer.render

        def capture_page(template, data):
            if template in {"workspace_audit.html", "admin_workspace.html"}:
                pages[template] = data
            return render(template, data)

        monkeypatch.setattr(app.state.renderer, "render", capture_page)
        date = now.date().isoformat()
        filters = {
            "from": date, "to": date, "actor": "OWNER@example.net", "app_id": app_id,
            "action": "app_source_published", "outcome": "accepted", "source": "mcp",
        }
        owner_page = "/workspace/audit"
        owner_export = f"{owner_page}/export"
        admin_page = f"/admin/workspaces/{owner_workspace}"
        admin_export = f"{admin_page}/audit/export"

        client.cookies.set("easley_session", "member-session", path="/")
        for path in (owner_page, owner_export, admin_page, admin_export):
            assert client.get(path, params=filters).status_code == 403

        client.cookies.set("easley_session", "owner-session", path="/")
        assert client.get(owner_page, params=filters).status_code == 200
        response = client.get(owner_export, params=filters)
        assert response.status_code == 200
        [published] = response.json()["events"]
        assert published["app_id"] == app_id and published["operation_id"] == 12
        owner_context = pages["workspace_audit.html"]
        [owner_event] = owner_context.history
        assert owner_event.id == published["id"]
        assert dict(owner_event.target_items)["App"] == "studio"
        assert dict(owner_context.audit_app_options) == {
            deleted_app: "archive (deleted)", app_id: "studio",
        }
        actions = dict(owner_context.audit_action_options)
        assert set(actions) == {
            "app_created", "app_source_published", "hosting_changed", "member_credentials_revoked",
        }
        [archived] = client.get(owner_export, params={
            **filters, "app_id": deleted_app,
        }).json()["events"]
        assert archived["app_id"] == deleted_app
        assert client.get(admin_export, params=filters).status_code == 403

        policy_filter = {"action": "hosting_changed"}
        [masked] = client.get(owner_export, params=policy_filter).json()["events"]
        assert masked["actor_id"] is None
        assert masked["actor_email"] == "Installation administrator"
        by_operator = {**policy_filter, "actor": "operator"}
        assert client.get(owner_export, params=by_operator).json()["events"] == []
        subjects = client.get(owner_export, params={
            "action": "member_credentials_revoked",
        }).json()["events"]
        assert [(event["actor_id"], event["subject_user_id"]) for event in subjects] == [
            (owner_id, None), (None, owner_id),
        ]

        client.cookies.set("easley_session", "operator-session", path="/")
        other_cursors = {"after": app_id, "member_after": "before@example.net"}
        history_cursor = str(published["id"] + 1)
        assert client.get(admin_page, params={
            **filters, **other_cursors, "history_before": history_cursor,
        }).status_code == 200
        admin_context = pages["admin_workspace.html"]
        assert [event.id for event in admin_context.history] == [published["id"]]
        assert admin_context.audit_app_options == owner_context.audit_app_options
        assert admin_context.audit_action_options == owner_context.audit_action_options
        for path, values in (
            (admin_context.history_newest_url, {**filters, **other_cursors}),
            (admin_context.members_first_url, {
                **filters, "after": app_id, "history_before": history_cursor,
            }),
            (admin_context.audit_clear_url, other_cursors),
            (admin_context.audit_export_csv_url, {**filters, "format": "csv"}),
        ):
            assert parse_qs(urlsplit(path).query) == {key: [value] for key, value in values.items()}
        assert client.get(admin_export, params=filters).json()["events"] == [published]
        [unmasked] = client.get(admin_export, params=by_operator).json()["events"]
        assert unmasked["id"] == masked["id"] and unmasked["actor_id"] == operator_id
        assert client.get(f"/admin/workspaces/{operator_workspace}/audit/export").status_code == 404
        with database.read() as session:
            assert session.scalar(select(models.WorkspaceAdminEvent.id).where(
                models.WorkspaceAdminEvent.action == "audit_exported",
            )) is None


def test_audit_routes_reject_invalid_filters_and_duplicate_cursors(tmp_path):
    config = _config(tmp_path)
    app = create_app(config)
    with TestClient(app, base_url=config.base_url, follow_redirects=False) as client:
        workspace_id = _seed_sessions(app.state.database)
        for path, token, cursor in (
            ("/workspace/audit", "owner-session", "before"),
            ("/workspace/audit/export", "owner-session", "before"),
            (f"/admin/workspaces/{workspace_id}", "operator-session", "history_before"),
            (f"/admin/workspaces/{workspace_id}/audit/export", "operator-session", "before"),
        ):
            client.cookies.set("easley_session", token, path="/")
            for query in (
                {"from": "2026-02-30"},
                {"from": "2026-12-05", "to": "2026-12-01"},
                {"actor": "x" * 321},
                {"app_id": "invalid"},
                [("source", "api"), ("source", "mcp")],
                [(cursor, "1"), (cursor, "2")],
            ):
                assert client.get(path, params=query).status_code == 400
            if path.endswith("/export"):
                for query in (
                    {"format": "pdf"}, {"format": ""}, [("format", "json"), ("format", "csv")],
                ):
                    assert client.get(path, params=query).status_code == 400


def test_csv_audit_export_continues_with_same_filters(tmp_path):
    config = _config(tmp_path)
    app = create_app(config)
    with TestClient(app, base_url=config.base_url, follow_redirects=False) as client:
        database = app.state.database
        _seed_sessions(database)
        now = datetime.now(UTC)
        app_id = "app_" + "c" * 32
        detail = 'Report café, "rev 1"\nReady'
        with database.write() as session:
            owner = session.scalar(select(models.User).where(models.User.email == "owner@example.net"))
            for number in range(1001):
                record_history(
                    session, owner.workspace_id, owner.id, "app_source_published", now,
                    detail=detail, source="api", app_id=app_id, source_version=number + 1,
                )
            record_history(
                session, owner.workspace_id, owner.id, "app_source_published", now,
                source="mcp", app_id=app_id,
            )

        client.cookies.set("easley_session", "owner-session", path="/")
        path = "/workspace/audit/export"
        filters = {"format": "csv", "source": "api", "app_id": app_id}
        response = client.get(path, params=filters)
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/csv")
        assert response.headers["content-disposition"].endswith('.csv"')
        assert response.headers["x-content-type-options"] == "nosniff"
        assert "no-store" in response.headers["cache-control"]
        rows = list(csv.DictReader(io.StringIO(response.text, newline="")))
        assert len(rows) == 1000
        assert rows[0]["detail"] == detail
        assert all(row["source"] == "api" and row["app_id"] == app_id for row in rows)
        match = re.fullmatch(r'<([^>]+)>; rel="next"', response.headers["link"])
        assert match
        continuation = urlsplit(match[1])
        assert continuation.path == path
        assert parse_qs(continuation.query) == {
            **{name: [value] for name, value in filters.items()},
            "before": [rows[-1]["id"]],
        }
        following = client.get(match[1])
        assert following.status_code == 200 and "link" not in following.headers
        [last] = list(csv.DictReader(io.StringIO(following.text, newline="")))
        assert last["source_version"] == "1" and int(last["id"]) < int(rows[-1]["id"])


def test_session_audit_records_only_successful_sign_outs(tmp_path):
    config = _config(tmp_path)
    app = create_app(config)
    with TestClient(app, base_url=config.base_url, follow_redirects=False) as client:
        database = app.state.database
        workspace_id = _seed_sessions(database)
        with database.write() as session:
            member = session.scalar(select(models.User).where(models.User.workspace_id == workspace_id))
            user_id = member.id
            second, token, csrf = new_control_session(user_id, datetime.now(UTC))
            third, _, _ = new_control_session(user_id, datetime.now(UTC))
            session.add_all([second, third])

        client.cookies.set("easley_session", "member-session", path="/")
        client.cookies.set("easley_csrf", "member-csrf", path="/")
        assert client.post("/connect/sign-out", data={"csrf": "invalid"}).status_code == 403
        assert client.post("/connect/sign-out", data={"csrf": "member-csrf"}).status_code == 303
        client.cookies.set("easley_session", "member-session", path="/")
        client.cookies.set("easley_csrf", "member-csrf", path="/")
        assert client.post("/connect/sign-out", data={"csrf": "member-csrf"}).status_code == 303
        with database.read() as session:
            assert set(session.scalars(select(models.Session.id).where(
                models.Session.user_id == user_id,
            ))) == {second.id, third.id}

        client.cookies.set("easley_session", token, path="/")
        client.cookies.set("easley_csrf", csrf, path="/")
        assert client.post("/logout", data={"csrf": csrf}).status_code == 303
        with database.read() as session:
            assert list(session.scalars(select(models.Session.id).where(
                models.Session.user_id == user_id,
            ))) == []
            events = session.scalars(select(models.WorkspaceAdminEvent).where(
                models.WorkspaceAdminEvent.workspace_id == workspace_id,
            ).order_by(models.WorkspaceAdminEvent.id)).all()
            assert all(token not in event.detail and csrf not in event.detail for event in events)
            projected = [project_history(event, "member@example.org") for event in events]
            assert [(event["action"], event["scope"], event["count"]) for event in projected] == [
                ("sign_out", "current_session", 1), ("sign_out", "all_sessions", 2),
            ]


def test_public_signup_uses_email_verification_after_waitlist_removal(tmp_path):
    config = _config(tmp_path)
    config.public_signup_enabled = True
    app = create_app(config)
    with TestClient(app, base_url=config.base_url) as client:
        mail = []
        app.state.sender = mail.append
        assert client.get("/").status_code == 200
        email = "applicant@example.net"
        csrf = client.cookies["easley_csrf"]
        for path in ("/waitlist", "/new/waitlist", "/ja/waitlist"):
            response = client.post(path, data={
                "csrf": csrf, "name": "Applicant", "email": email,
                "use_case": "internal-tools", "team_size": "just-me", "role": "build-apps",
            })
            assert response.status_code == 404
        with app.state.database.read() as session:
            assert session.scalar(select(models.WaitlistSignup.id)) is None
        assert not mail

        response = client.post("/signup", data={"csrf": csrf, "email": email})
        assert response.status_code == 200
        assert "easley_signup" in client.cookies
        [message] = mail
        assert message.recipient == email


def test_retired_admin_routes_preserve_waitlist_records_and_existing_invites(tmp_path):
    config = _config(tmp_path)
    app = create_app(config)
    with TestClient(app, base_url=config.base_url) as client:
        database = app.state.database
        workspace_id = _seed_sessions(database)
        now = datetime.now(UTC)
        token = "existing-operator-invitation"
        invite_email = "invited@example.org"
        with database.write() as session:
            operator = session.scalar(select(models.User).where(models.User.email == "operator@gmail.com"))
            signup_row = models.WaitlistSignup(
                name="Applicant", email="applicant@example.net", use_case="internal-tools",
                team_size="just-me", role="build-apps", created_at=stamp(now),
            )
            session.add_all([signup_row, models.BetaInvite(
                token_hash=hash_secret(token), email=invite_email, workspace_id=workspace_id,
                actor_user_id=operator.id, expires_at=stamp(now + timedelta(days=1)),
                created_at=stamp(now),
            )])
            session.flush()
            signup_id = signup_row.id
        client.cookies.set("easley_session", "operator-session", path="/")
        client.cookies.set("easley_csrf", "operator-csrf", path="/")

        waitlist_path = f"/admin/waitlist/{signup_id}/delete"
        assert client.get(waitlist_path).status_code == 404
        assert client.post(
            waitlist_path, data={"csrf": "operator-csrf", "confirm": "delete"},
        ).status_code == 404
        assert client.post(
            "/admin/invites", data={"csrf": "operator-csrf", "email": invite_email},
        ).status_code == 404
        with database.read() as session:
            assert session.get(models.WaitlistSignup, signup_id).email == "applicant@example.net"
        assert invites.read_beta_invite(database, token).email == invite_email


def test_admin_creates_named_workspace_for_verified_domain(tmp_path):
    config = _config(tmp_path)
    app = create_app(config)
    with TestClient(app, base_url=config.base_url) as client:
        database = app.state.database
        _seed_sessions(database)
        client.cookies.set("easley_session", "operator-session", path="/")
        client.cookies.set("easley_csrf", "operator-csrf", path="/")
        domain = "managed.example.net"
        response = client.post("/admin/workspaces", data={
            "csrf": "operator-csrf", "domain": domain, "confirm": "domain-access",
        }, follow_redirects=False)
        assert response.status_code == 422
        with database.read() as session:
            assert session.scalar(select(models.Workspace.id).where(models.Workspace.domain == domain)) is None

        response = client.post("/admin/workspaces", data={
            "csrf": "operator-csrf", "name": "Managed Team", "join_mode": "domain",
            "admitted_domain": domain,
        }, follow_redirects=False)
        assert response.status_code == 303
        workspace_id = int(response.headers["location"].rsplit("/", 1)[-1])
        with database.read() as session:
            policy = session.get(models.WorkspacePolicy, workspace_id)
            assert (policy.scope, policy.join_mode, policy.admitted_domain) == ("managed", "domain", domain)


def test_admin_workspace_writes_require_operator_csrf_and_current_revision(tmp_path):
    app = create_app(_config(tmp_path))
    with TestClient(app, base_url="http://localhost:8080") as client:
        database = app.state.database
        for public_path in ("/", "/ja", "/pricing", "/connect", "/connect?tool=claude"):
            assert client.get(public_path).status_code == 200
        for removed_path in ("/new", "/new/"):
            assert client.get(removed_path, follow_redirects=False).status_code == 404
        workspace_id = _seed_sessions(database)
        client.cookies.clear()
        client.cookies.set("easley_session", "member-session", path="/")
        client.cookies.set("easley_csrf", "member-csrf", path="/")
        assert client.get("/admin").status_code == 403
        assert client.get("/workspace/audit").status_code == 403
        assert client.get("/workspace/audit/export").status_code == 403
        assert client.get(f"/admin/workspaces/{workspace_id}/audit/export").status_code == 403
        invitation_mail = []
        original_sender = app.state.sender
        app.state.sender = invitation_mail.append
        member_invite = {"csrf": "member-csrf", "email": "invited-by-member@example.org"}
        assert client.post(
            "/workspace/invites", data={**member_invite, "csrf": ""}, follow_redirects=False,
        ).status_code == 403
        assert client.post(
            "/workspace/invites", data={**member_invite, "email": "outside@example.net"},
            follow_redirects=False,
        ).status_code == 422
        assert client.post("/workspace/invites", data=member_invite, follow_redirects=False).status_code == 303
        assert len(invitation_mail) == 1
        token = re.search(r"/invite/([A-Za-z0-9_-]+)", invitation_mail[0].body)[1]
        invite = invites.read_beta_invite(database, token)
        assert (invite.workspace_id, invite.email, invite.issuer) == (
            workspace_id, member_invite["email"], "member",
        )
        assert client.post(
            "/workspace/invites/revoke", data=member_invite, follow_redirects=False,
        ).status_code == 303
        with pytest.raises(invites.InviteUnavailable):
            invites.read_beta_invite(database, token)
        app.state.sender = original_sender

        client.cookies.set("easley_session", "owner-session", path="/")
        client.cookies.set("easley_csrf", "owner-csrf", path="/")
        assert client.get("/workspace/audit").status_code == 200
        owner_export = client.get("/workspace/audit/export")
        assert owner_export.status_code == 200
        assert "no-store" in owner_export.headers["cache-control"]
        assert "attachment" in owner_export.headers["content-disposition"]
        [owner_event] = owner_export.json()["events"]
        assert owner_event["action"] == "hosting_changed"
        assert owner_event["actor_email"] == "Installation administrator"
        assert owner_event["actor_id"] is None

        client.cookies.set("easley_session", "operator-session", path="/")
        client.cookies.set("easley_csrf", "operator-csrf", path="/")
        path = f"/admin/workspaces/{workspace_id}/limits"
        missing_csrf = client.post(
            path, data={"revision": "0", "app_limit": "5", "member_limit": ""},
        )
        assert missing_csrf.status_code == 403

        saved = client.post(
            path,
            data={"csrf": "operator-csrf", "revision": "0", "app_limit": "5", "member_limit": ""},
            follow_redirects=False,
        )
        assert saved.status_code == 303
        with database.read() as session:
            workspace = session.get(models.Workspace, workspace_id)
            assert (workspace.app_limit, workspace.member_limit) == (5, None)
            assert workspace.limits_revision == 1

        new_workspace = client.post(
            "/admin/workspaces",
            data={"csrf": "operator-csrf", "name": "Invited Team",
                  "join_mode": "email", "custom_domains_enabled": "true"},
            follow_redirects=False,
        )
        assert new_workspace.status_code == 303
        managed_path = new_workspace.headers["location"].split("?", 1)[0]
        managed_id = int(managed_path.rsplit("/", 1)[-1])
        with database.read() as session:
            workspace = session.get(models.Workspace, managed_id)
            policy = session.get(models.WorkspacePolicy, managed_id)
            assert (policy.scope, policy.join_mode, policy.custom_domains_enabled) == (
                "managed", "email", 1,
            )
            assert workspace.owner_email == ""
            assert session.scalar(select(models.User).where(models.User.workspace_id == managed_id)) is None

        assert client.post(
            f"{managed_path}/hosting", data={"revision": "0"}, follow_redirects=False,
        ).status_code == 403
        assert client.post(
            f"{managed_path}/hosting", data={"csrf": "operator-csrf", "revision": "0"},
            follow_redirects=False,
        ).status_code == 303
        assert client.post(
            f"{managed_path}/access",
            data={"csrf": "operator-csrf", "revision": "0", "join_mode": "link"},
            follow_redirects=False,
        ).status_code == 409
        assert client.post(
            f"{managed_path}/access",
            data={"csrf": "operator-csrf", "revision": "1", "join_mode": "link"},
            follow_redirects=False,
        ).status_code == 303
        with database.read() as session:
            policy = session.get(models.WorkspacePolicy, managed_id)
            assert (policy.join_mode, policy.custom_domains_enabled, policy.revision) == ("link", 0, 2)
            actions = session.scalars(
                select(models.WorkspaceAdminEvent.action)
                .where(models.WorkspaceAdminEvent.workspace_id == managed_id)
            ).all()
            assert set(actions) == {"workspace_created", "hosting_changed", "access_changed"}

        attempted_mail = []

        def failed_delivery(message):
            attempted_mail.append(message)
            raise OSError("test mail provider unavailable")

        app.state.sender = failed_delivery
        invite_path = f"{managed_path}/invites"
        issued = client.post(
            invite_path,
            data={"csrf": "operator-csrf", "email": "delivery@example.net", "send_email": "true"},
        )
        assert issued.status_code == 201
        assert "no-store" in issued.headers["cache-control"]
        token = re.search(r"/invite/([A-Za-z0-9_-]+)", issued.text)[1]
        assert len(attempted_mail) == 1
        assert token not in client.get(managed_path).text

        # The delivery address of a link invitation does not restrict its claim.
        proof = invites.start_invite_verification(
            database, token, "claimant@example.org", "claim-browser",
        )
        rendezvous = Barrier(2, timeout=5)

        def accept():
            rendezvous.wait()
            try:
                return invites.accept_beta_invite(
                    database, token, "test invited password", email=proof.email,
                    code=proof.code, browser_binding="claim-browser",
                ).user_id
            except invites.InviteUnavailable:
                return None

        with ThreadPoolExecutor(max_workers=2) as executor:
            claims = [executor.submit(accept) for _ in range(2)]
            assert sum(claim.result(timeout=10) is not None for claim in claims) == 1

        copy_only = client.post(invite_path, data={"csrf": "operator-csrf"})
        assert copy_only.status_code == 201
        assert len(attempted_mail) == 1
        first_token = re.search(r"/invite/([A-Za-z0-9_-]+)", copy_only.text)[1]
        old_proof = invites.start_invite_verification(
            database, first_token, "member@example.org", "old-browser",
        )
        with pytest.raises(signup.MembershipConflict):
            invites.accept_beta_invite(
                database, first_token, "test invited password", email=old_proof.email,
                code=old_proof.code, browser_binding="old-browser",
            )
        with database.read() as session:
            invite_id = session.get(models.InviteMetadata, hash_secret(first_token)).id
        reissued = client.post(f"{invite_path}/{invite_id}/reissue", data={"csrf": "operator-csrf"})
        assert reissued.status_code == 201
        pending_token = re.search(r"/invite/([A-Za-z0-9_-]+)", reissued.text)[1]
        assert first_token != pending_token
        with database.read() as session:
            old_hash = hash_secret(first_token)
            assert session.get(models.BetaInvite, old_hash).consumed_at is not None
            assert session.get(models.InviteProof, old_hash) is None
        access_path = f"{managed_path}/access"
        stricter = {"csrf": "operator-csrf", "revision": "2", "join_mode": "email"}
        assert client.post(access_path, data=stricter, follow_redirects=False).status_code == 200
        with database.read() as session:
            assert session.get(models.BetaInvite, hash_secret(pending_token)).consumed_at is None
        assert client.post(
            access_path, data={**stricter, "confirm_revocations": "1"}, follow_redirects=False,
        ).status_code == 303
        with database.read() as session:
            assert session.get(models.InviteMetadata, hash_secret(pending_token)).revoked_at is not None
            records = session.scalars(
                select(models.WorkspaceAdminEvent).where(
                    models.WorkspaceAdminEvent.workspace_id == managed_id,
                )
            ).all()
            assert [row.action for row in records].count("invite_accepted") == 1
            assert all(token not in row.detail and pending_token not in row.detail for row in records)

        stale = client.post(
            path,
            data={"csrf": "operator-csrf", "revision": "0", "app_limit": "9", "member_limit": "9"},
        )
        assert stale.status_code == 409
        with database.read() as session:
            workspace = session.get(models.Workspace, workspace_id)
            assert (workspace.app_limit, workspace.member_limit) == (5, None)
            assert workspace.limits_revision == 1
        exported = client.get(f"/admin/workspaces/{managed_id}/audit/export")
        assert exported.status_code == 200
        assert token not in exported.text and pending_token not in exported.text
        assert {entry["outcome"] for entry in exported.json()["events"]} == {"accepted"}
        other_export = client.get(f"/admin/workspaces/{workspace_id}/audit/export")
        records = other_export.json()["events"]
        assert [entry["action"] for entry in records] == [
            "limits_changed", "invite_revoked", "invite_created",
        ]
        assert records[0]["before"] == {"app_limit": None, "member_limit": None}
        assert records[0]["after"] == {"app_limit": 5, "member_limit": None}
        assert records[0]["source"] == "dashboard"
        assert client.get(f"/admin/workspaces/{workspace_id}/audit/export?before=-1").status_code == 400
        now = datetime.now(UTC)
        with database.write() as session:
            operator = session.scalar(select(models.User.id).where(models.User.email == "operator@gmail.com"))
            cutoff = now - timedelta(days=14)
            record_history(session, workspace_id, operator, "outside_window", cutoff - timedelta(microseconds=1))
            record_history(session, workspace_id, operator, "window_start", cutoff)
        with database.read() as session:
            newest, cursor = audit_page(session, workspace_id, 0, 1, now=now)
            assert [event.action for event, _ in newest] == ["window_start"]
            older, cursor = audit_page(session, workspace_id, cursor, 3, now=now)
            assert [event.action for event, _ in older] == [
                "limits_changed", "invite_revoked", "invite_created",
            ]
            assert cursor == 0

        target_email = "targeted@example.org"
        targeted = client.post(
            invite_path, data={"csrf": "operator-csrf", "email": target_email},
        )
        assert targeted.status_code == 201
        targeted_token = re.search(r"/invite/([A-Za-z0-9_-]+)", targeted.text)[1]
        claimant_path = f"/invite/{targeted_token}"
        client.cookies.clear()
        app.state.sender = attempted_mail.append
        assert client.get("/signup", follow_redirects=False).headers["location"] == "/login"
        assert client.get(claimant_path).status_code == 200
        with database.read() as session:
            invite_hash = hash_secret(targeted_token)
            assert session.get(models.InviteProof, invite_hash) is None
            assert session.get(models.BetaInvite, invite_hash).consumed_at is None
        csrf = client.cookies["easley_csrf"]
        accept_form = {
            "csrf": csrf, "email": target_email, "code": "000000",
            "password": "test invited password", "password_confirm": "test invited password",
        }
        assert client.post(f"{claimant_path}/accept", data=accept_form).status_code == 422
        assert client.post(
            f"{claimant_path}/verify", data={"csrf": csrf, "email": target_email},
        ).status_code == 200
        assert attempted_mail[-1].recipient == target_email
        code = re.search(r"(?m)^\d{6}$", attempted_mail[-1].body)[0]
        mail_count = len(attempted_mail)
        early_resend = client.post(
            f"{claimant_path}/verify", data={"csrf": csrf, "email": target_email},
        )
        assert early_resend.status_code == 429
        assert len(attempted_mail) == mail_count
        signed_in = client.post(
            f"{claimant_path}/accept", data={**accept_form, "code": code}, follow_redirects=False,
        )
        assert signed_in.status_code == 303
        assert signed_in.headers["location"] == "/dashboard/"
        assert "easley_session" in client.cookies

        removed_session = client.cookies["easley_session"]
        now = datetime.now(UTC)
        with database.read() as session:
            member = session.scalar(select(models.User).where(models.User.email == target_email))
            recipient = session.scalar(
                select(models.User).where(models.User.email == "claimant@example.org")
            )
            owner = session.scalar(select(models.User).where(models.User.email == "owner@example.net"))
            operator_id = session.scalar(select(models.User.id).where(models.User.email == "operator@gmail.com"))
            domain_member_id = session.scalar(select(models.User.id).where(models.User.email == "member@example.org"))
        transferred_app = catalog.create_app(
            database, catalog.Actor(managed_id, member.id, can_manage=True),
            "handover-test", "handover-create-test", now, now=now,
        ).app
        key, _ = handoff.create_app_key(
            database, app_id=transferred_app.id, workspace_id=managed_id, user_id=member.id, now=now,
        )
        with database.write() as session:
            session.add(models.OAuthClient(id="removal-test", redirect_uris="[]", created_at=stamp(now)))
            session.flush()
            session.add(models.OAuthToken(
                token_hash=hash_secret("removed-member-api-token"), family_id="removal-test",
                kind="access", user_id=member.id, client_id="removal-test",
                resource=app.state.config.api_resource, scope="apps:read",
                expires_at=stamp(now + timedelta(hours=1)), created_at=stamp(now),
            ))
        member_bearer = {"Authorization": "Bearer removed-member-api-token"}
        assert client.get("/api/v1/apps", headers=member_bearer).status_code == 200
        remove_path = f"{managed_path}/members/{member.id}/remove"
        assert client.get(remove_path).status_code == 403
        client.cookies.clear()
        client.cookies.set("easley_session", "operator-session", path="/")
        client.cookies.set("easley_csrf", "operator-csrf", path="/")
        assert client.get(remove_path).status_code == 200
        assert client.get(f"/admin/workspaces/{workspace_id}/members/{member.id}/remove").status_code == 404
        assert client.get(
            f"/admin/workspaces/{owner.workspace_id}/members/{owner.id}/remove"
        ).status_code == 403
        confirmation = {
            "recipient_id": str(recipient.id), "expected_apps": app_handover_digest([transferred_app.id]),
        }
        assert client.post(remove_path, data=confirmation).status_code == 403
        confirmation["csrf"] = "operator-csrf"
        assert client.post(
            remove_path, data={**confirmation, "expected_apps": app_handover_digest([])},
            follow_redirects=False,
        ).status_code == 409
        for _ in range(2):
            assert client.post(remove_path, data=confirmation, follow_redirects=False).status_code == 303
        with database.read() as session:
            transferred = session.get(models.App, transferred_app.id)
            assert (transferred.creator_id, transferred.origin, transferred.current_version) == (
                recipient.id, transferred_app.origin, transferred_app.current_version,
            )
            assert transferred.control_revision == transferred_app.control_revision + 1
            assert session.get(models.RemovedMember, member.id).workspace_id == managed_id
            assert session.get(models.Session, hash_secret(removed_session)) is None
            assert session.get(models.MemberPassword, member.id) is None
            assert signup.member_usage(session, session.get(models.Workspace, managed_id), now, 3).members == 1
            actions = session.scalars(
                select(models.WorkspaceAdminEvent.action).where(
                    models.WorkspaceAdminEvent.workspace_id == managed_id,
                )
            ).all()
            assert actions.count("member_removed") == actions.count("app_creator_changed") == 1
        assert handoff.authorize_app_key(database, app_id=transferred_app.id, key=key, now=now) is None
        assert client.get("/api/v1/apps", headers=member_bearer).status_code == 401
        with pytest.raises(passwords.PasswordLoginFailed):
            passwords.sign_in_with_member_password(database, target_email, "test invited password", now=now)
        with database.write() as session, pytest.raises(signup.IdentityError):
            signup.sign_in(session, target_email, now, 3)
        with pytest.raises(signup.IdentityError):
            invites.create_admin_invite(database, operator_id, managed_id, email=target_email, now=now)
        outstanding = invites.create_workspace_invite(
            database, domain_member_id, workspace_id, "outstanding@example.org", now=now,
        )
        assert client.post(
            f"/admin/workspaces/{workspace_id}/members/{domain_member_id}/remove",
            data={"csrf": "operator-csrf", "expected_apps": app_handover_digest([])},
            follow_redirects=False,
        ).status_code == 303
        with database.write() as session, pytest.raises(signup.IdentityError):
            signup.sign_in(session, "member@example.org", now, 3)
        with pytest.raises(invites.InviteUnavailable):
            invites.read_beta_invite(database, outstanding.token)
        client.cookies.clear()
        client.cookies.set("easley_session", removed_session, path="/")
        assert client.get("/dashboard/", follow_redirects=False).status_code == 303
