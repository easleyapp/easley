import csv
import io
import json
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, time, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from easley_core import audit as audit_module
from easley_core.audit import (
    AUDIT_OUTCOMES,
    AUDIT_SOURCES,
    AuditFilter,
    audit_page,
    project_history,
    record_history,
    visible_subject_ids,
)
from easley_core.identity.credentials import stamp
from easley_core.store import models
from easley_core.store.database import Database
from easley_core.web import audit_view
from easley_core.web.audit_view import (
    AUDIT_CSV_COLUMNS,
    audit_cursor,
    audit_entries,
    audit_export,
    parse_audit_cursor,
    parse_audit_filters,
    parse_audit_format,
)

NOW = datetime.now(UTC).replace(microsecond=123456)
APP_A = "app_" + "a" * 32
APP_B = "app_" + "b" * 32
ADMIN_LABEL = "Installation administrator"


@pytest.fixture
def database(tmp_path):
    opened = Database(tmp_path / "audit.sqlite", initialize=True)
    try:
        yield opened
    finally:
        opened.close()


def _workspace(session, *, name: str, host: str, domain: str | None = None):
    workspace = models.Workspace(
        kind="domain" if domain else "personal",
        domain=domain,
        name=name,
        name_key=name.casefold(),
        owner_email="",
        host=host,
        plan="free",
        created_at=stamp(NOW),
        app_limit=None,
        member_limit=None,
        limits_revision=0,
    )
    session.add(workspace)
    session.flush()
    return workspace


def _user(session, workspace_id: int, email: str):
    user = models.User(
        email=email, workspace_id=workspace_id, created_at=stamp(NOW),
    )
    session.add(user)
    session.flush()
    return user


def _seed_people(database):
    with database.write() as session:
        workspace = _workspace(session, name="Owner workspace", host="owner.easley.app")
        other = _workspace(session, name="Other workspace", host="other.easley.app")
        owner = _user(session, workspace.id, "owner@example.test")
        member = _user(session, workspace.id, "team.member@example.test")
        external_admin = _user(session, other.id, "admin@example.test")
        external_subject = _user(session, other.id, "subject@example.test")
        return {
            "workspace": workspace.id,
            "other": other.id,
            "owner": owner.id,
            "member": member.id,
            "external_admin": external_admin.id,
            "external_subject": external_subject.id,
        }


def _raw_event(
    database, workspace_id: int, actor_id: int, action: str, detail: str,
    *, when: datetime = NOW, invite_id: str | None = None,
):
    with database.write() as session:
        event = models.WorkspaceAdminEvent(
            workspace_id=workspace_id,
            actor_id=actor_id,
            action=action,
            detail=detail,
            invite_id=invite_id,
            created_at=stamp(when),
        )
        session.add(event)
        session.flush()
        return event.id


def _wrapped(**payload):
    return "easley-audit:" + json.dumps(
        {"version": 1, **payload}, ensure_ascii=False, separators=(",", ":"),
    )


def test_audit_projection_keeps_legacy_attribution_and_masks_external_actor():
    event = models.WorkspaceAdminEvent(
        id=1, workspace_id=1, actor_id=2, action="hosting_changed",
        created_at="2026-12-01T00:00:00Z", detail="Custom domains enabled",
    )
    owner = project_history(event, ADMIN_LABEL)
    admin = project_history(event, "admin@example.com")
    assert owner["actor_id"] is None
    assert owner["actor_email"] == ADMIN_LABEL
    assert admin["actor_id"] == 2 and admin["actor_email"] == "admin@example.com"
    assert owner["detail"] == admin["detail"] == event.detail
    assert owner["outcome"] == "accepted" and owner["source"] == "unknown"
    event.action = "domain_verified_automatically"
    system = project_history(event, "member@example.com")
    assert system["actor_id"] is system["actor_email"] is None
    assert system["actor_type"] == system["source"] == "system"
    assert system["subject_user_id"] == 2


@pytest.mark.parametrize("detail", [
    "easley-audit:invalid-private-payload",
    'easley-audit:{"version":2,"detail":"private payload"}',
])
def test_audit_projection_handles_unsupported_event_details(detail):
    event = models.WorkspaceAdminEvent(
        id=1, workspace_id=1, actor_id=2, action="sign_in",
        created_at="2026-12-01T00:00:00Z", detail=detail,
    )
    projected = project_history(event, "member@example.com")
    assert projected["detail"] == ""
    assert projected["actor_id"] is projected["actor_email"] is None
    assert projected["actor_type"] == projected["outcome"] == "unknown"


def test_audit_projection_only_exposes_recognized_fields():
    event = models.WorkspaceAdminEvent(
        id=1, workspace_id=1, actor_id=2, action="app_visibility_changed",
        created_at="2026-12-01T00:00:00Z",
        detail=(
            'easley-audit:{"version":1,"source":"api","detail":"Made private",'
            '"actor_id":9,"payload":"internal data","after":{"public":false,"extra":"secret"}}'
        ),
    )
    projected = project_history(event, "member@example.com")
    assert projected["source"] == "api"
    assert projected["detail"] == "Made private"
    assert projected["actor_id"] == 2
    assert projected["after"] == {"public": False}
    assert "payload" not in projected


def test_audit_filter_and_cursor_parsing_normalizes_and_rejects_bad_values():
    assert AuditFilter().as_params() == {}
    with pytest.raises(FrozenInstanceError):
        AuditFilter().actor = "account"  # type: ignore[misc]
    params = {
        "from": "2026-12-01",
        "to": "2026-12-02",
        "actor": "Team Member",
        "app_id": APP_A,
        "action": "app_source_published",
        "outcome": "failed",
        "source": "api",
    }
    assert parse_audit_filters(params).as_params() == params
    assert parse_audit_filters({
        "from": "", "to": " ", "actor": "", "app_id": "", "action": "",
        "outcome": "", "source": "",
    }).as_params() == {}
    assert parse_audit_filters({"actor": " user@example.test "}).as_params() == {
        "actor": "user@example.test",
    }
    assert set(AUDIT_SOURCES) == {"dashboard", "api", "mcp", "system", "unknown"}
    assert set(AUDIT_OUTCOMES) == {
        "accepted", "completed", "failed", "cancelled", "skipped", "denied", "unknown",
    }
    for value in ("2026-02-30", "20261201", "not-a-date"):
        with pytest.raises(ValueError):
            parse_audit_filters({"from": value})
    with pytest.raises(ValueError):
        parse_audit_filters({"from": "2026-12-05", "to": "2026-12-01"})
    for actor in ("x" * 321, "admin\x00@example.test", "Team\nMember"):
        with pytest.raises(ValueError):
            parse_audit_filters({"actor": actor})
    for app_id in ("invalid", "app_" + "A" * 32, "app_" + "a" * 31):
        with pytest.raises(ValueError):
            parse_audit_filters({"app_id": app_id})
    for action in ("Foo", "_action", "action-name", "a" * 65):
        with pytest.raises(ValueError):
            parse_audit_filters({"action": action})
    with pytest.raises(ValueError):
        parse_audit_filters({"outcome": "bogus"})
    with pytest.raises(ValueError):
        parse_audit_filters({"source": "operator_cli"})
    with pytest.raises(ValueError):
        parse_audit_filters({"source": ["api", "mcp"]})
    assert audit_cursor("") == 0 and audit_cursor("7") == 7
    assert audit_cursor("0") is None and audit_cursor("x") is None
    assert parse_audit_cursor({}, "before") == 0
    assert parse_audit_cursor({"before": ""}, "before") == 0
    assert parse_audit_cursor({"history_before": "9"}, "history_before") == 9
    for params, key in (
        ({"before": ["1", "2"]}, "before"),
        ({"before": "-1"}, "before"),
        ({"before": "0"}, "before"),
        ({"before": "abc"}, "before"),
        ({"before": " 1"}, "before"),
    ):
        with pytest.raises(ValueError):
            parse_audit_cursor(params, key)
    assert parse_audit_format({}) == "json"
    assert parse_audit_format({"format": "csv"}) == "csv"
    for value in ("", "pdf", ["json", "csv"]):
        with pytest.raises(ValueError):
            parse_audit_format({"format": value})


def test_audit_page_filters_match_projection_for_legacy_and_structured_rows(database):
    people = _seed_people(database)
    workspace = people["workspace"]
    owner, member = people["owner"], people["member"]
    admin = people["external_admin"]
    with database.write() as session:
        record_history(
            session, workspace, member, "hosting_changed", NOW,
            detail="Custom domains enabled",
        )
        record_history(
            session, workspace, member, "app_source_published", NOW,
            detail="Published v2", source="mcp", app_id=APP_A, source_version=2,
        )
        record_history(
            session, workspace, owner, "member_removed", NOW,
            detail="Removed member", source="dashboard", outcome="completed",
            subject_user_id=member,
        )
        record_history(
            session, workspace, admin, "limits_changed", NOW,
            detail="Changed limits", source="dashboard", before={"app_limit": None},
            after={"app_limit": 5},
        )
        record_history(
            session, people["other"], admin,
            "hosting_changed", NOW, detail="Other workspace",
        )
    _raw_event(
        database, workspace, member, "domain_verified_automatically",
        "Verified ownership",
    )
    _raw_event(
        database, workspace, owner, "app_source_published",
        _wrapped(
            detail="Invalid fields", source="bogus", outcome="bogus",
            actor_type="bogus", app_id=123,
        ),
    )
    _raw_event(
        database, workspace, member, "sign_in", "easley-audit:{broken",
    )
    _raw_event(
        database, workspace, admin, "oauth_grant_revoked_on_reuse",
        "easley-audit:{broken",
    )
    _raw_event(
        database, workspace, owner, "hosting_changed",
        'easley-audit:{"version":2,"detail":"Future version"}',
    )
    _raw_event(
        database, workspace, member, "sign_in", "easley-audit:" + json.dumps({
            "version": 1.0, "source": "api", "outcome": "failed",
        }),
    )
    _raw_event(
        database, workspace, member, "hosting_changed",
        "easley-audit:" + "x" * 5000,
    )
    duplicate_id = _raw_event(
        database, workspace, member, "hosting_changed",
        'easley-audit:{"version":1,"source":"api","source":"mcp","outcome":"failed"}',
    )
    malformed_ids = {
        _raw_event(database, workspace, member, "hosting_changed", raw)
        for raw in (
            'easley-audit:{"version":1,"source":"api","note":NaN}',
            'easley-audit:{"version":1,"source":"api"}\x00trailing-data',
        )
    }

    with database.read() as session:
        for owner_view in (True, False):
            all_rows, _ = audit_page(
                session, workspace, 0, 100, owner_view=owner_view, now=NOW,
            )
            projected = {
                event.id: project_history(event, label)
                for event, label in all_rows
            }
            assert len(projected) == 14
            assert all(event.workspace_id == workspace for event, _ in all_rows)
            assert projected[duplicate_id]["source"] == "api"
            assert all(projected[event_id]["outcome"] == "unknown" for event_id in malformed_ids)
            cases = [
                AuditFilter(actor="owner@example.test"),
                AuditFilter(actor="TEAM MEMBER"),
                AuditFilter(actor="admin@example.test"),
                AuditFilter(actor="%"),
                *[AuditFilter(outcome=value) for value in sorted(AUDIT_OUTCOMES)],
                *[AuditFilter(source=value) for value in sorted(AUDIT_SOURCES)],
                AuditFilter(action="app_source_published"),
                AuditFilter(action="domain_verified_automatically"),
                AuditFilter(app_id=APP_A),
                AuditFilter(
                    actor="Team Member", action="app_source_published",
                    source="mcp", outcome="accepted", app_id=APP_A,
                ),
            ]
            for filters in cases:
                expected = [
                    event.id for event, _ in all_rows
                    if _matches(projected[event.id], filters)
                ]
                rows, _ = audit_page(
                    session, workspace, 0, 100, owner_view=owner_view,
                    now=NOW, filters=filters,
                )
                assert [event.id for event, _ in rows] == expected, filters

        # Legacy automatic system attribution, malformed/unsupported rows and
        # invalid typed fields use the same fallback values as project_history.
        rows, _ = audit_page(session, workspace, 0, 100, owner_view=False, now=NOW)
        projected_rows = [
            (event, project_history(event, label))
            for event, label in rows
        ]
        automatic_system = next(
            item for event, item in projected_rows
            if event.detail == "Verified ownership"
        )
        assert automatic_system["actor_type"] == automatic_system["source"] == "system"
        assert automatic_system["outcome"] == "accepted"
        malformed = next(
            item for event, item in projected_rows
            if event.detail == "easley-audit:{broken" and event.action == "sign_in"
        )
        assert malformed["actor_type"] == "unknown"
        assert malformed["outcome"] == malformed["source"] == "unknown"
        malformed_auto = next(
            item for event, item in projected_rows
            if event.action == "oauth_grant_revoked_on_reuse"
        )
        assert malformed_auto["actor_type"] == malformed_auto["outcome"] == "unknown"
        assert malformed_auto["source"] == "system"
        invalid_detail = _wrapped(
            detail="Invalid fields", source="bogus", outcome="bogus",
            actor_type="bogus", app_id=123,
        )
        invalid_fields = next(
            item for event, item in projected_rows
            if event.detail == invalid_detail
        )
        assert invalid_fields["source"] == "unknown"
        assert invalid_fields["outcome"] == "accepted"
        assert invalid_fields["actor_type"] == "account"
        overlong = next(
            item for event, item in projected_rows
            if event.detail == "easley-audit:" + "x" * 5000
        )
        assert overlong["actor_type"] == overlong["outcome"] == "unknown"
        assert overlong["detail"] == ""


def _matches(projected: dict, filters: AuditFilter) -> bool:
    if filters.actor is not None:
        email = projected["actor_email"]
        if not projected["actor_id"] or not email:
            return False
        name = email.split("@")[0].replace(".", " ")
        if filters.actor.lower() not in (email, name):
            return False
    if filters.app_id is not None and projected.get("app_id") != filters.app_id:
        return False
    if filters.action is not None and projected["action"] != filters.action:
        return False
    if filters.outcome is not None and projected["outcome"] != filters.outcome:
        return False
    if filters.source is not None and projected["source"] != filters.source:
        return False
    return True


def test_audit_page_applies_filters_before_limit_and_keeps_exclusive_cursor(database):
    people = _seed_people(database)
    workspace = people["workspace"]
    owner = people["owner"]
    with database.write() as session:
        for index in range(6):
            record_history(
                session, workspace, owner, "app_source_published",
                NOW + timedelta(seconds=index),
                detail=f"Entry {index}",
                source="api" if index % 2 == 0 else "dashboard",
                app_id=APP_A,
            )
    with database.read() as session:
        filters = AuditFilter(source="api")
        all_rows, _ = audit_page(
            session, workspace, 0, 100, now=NOW, filters=filters,
        )
        expected = [event.id for event, _ in all_rows]
        assert len(expected) == 3
        first, cursor = audit_page(
            session, workspace, 0, 2, now=NOW, filters=filters,
        )
        assert [event.id for event, _ in first] == expected[:2]
        assert cursor == expected[1]
        second, final = audit_page(
            session, workspace, cursor, 2, now=NOW, filters=filters,
        )
        assert [event.id for event, _ in second] == expected[2:]
        assert final == 0
        assert not {event.id for event, _ in first} & {event.id for event, _ in second}


def test_audit_page_enforces_utc_date_days_and_rolling_cutoff(database):
    people = _seed_people(database)
    workspace = people["workspace"]
    owner = people["owner"]
    cutoff = NOW - timedelta(days=14)
    day = (NOW - timedelta(days=2)).date()
    day_start = datetime.combine(day, time.min, UTC)
    day_after = day_start + timedelta(days=1)
    timestamps = {
        "before_window": cutoff - timedelta(microseconds=1),
        "at_cutoff": cutoff,
        "before_day": day_start - timedelta(microseconds=1),
        "day_start": day_start,
        "day_end": day_after - timedelta(microseconds=1),
        "next_day": day_after,
    }
    with database.write() as session:
        for name, when in timestamps.items():
            record_history(
                session, workspace, owner, name, when, detail=name,
            )
    with database.read() as session:
        window_rows, _ = audit_page(session, workspace, 0, 100, now=NOW)
        names = {event.action for event, _ in window_rows}
        assert "before_window" not in names and "at_cutoff" in names
        assert "before_day" in names and "next_day" in names
        day_rows, _ = audit_page(
            session, workspace, 0, 100, now=NOW,
            filters=AuditFilter(date_from=day, date_to=day),
        )
        assert [event.action for event, _ in day_rows] == ["day_end", "day_start"]
        intersect_rows, _ = audit_page(
            session, workspace, 0, 100, now=NOW,
            filters=AuditFilter(
                date_from=(cutoff - timedelta(days=1)).date(), date_to=NOW.date(),
            ),
        )
        names = {event.action for event, _ in intersect_rows}
        assert "before_window" not in names and "at_cutoff" in names


def test_audit_subject_redaction_and_hidden_actor_filters(database):
    people = _seed_people(database)
    workspace = people["workspace"]
    owner, member = people["owner"], people["member"]
    admin, external_subject = people["external_admin"], people["external_subject"]
    with database.write() as session:
        record_history(
            session, workspace, admin, "member_credentials_revoked", NOW,
            detail="External admin revoked member", source="dashboard",
            outcome="completed", subject_user_id=member,
            credential_categories=["sessions"],
        )
        record_history(
            session, workspace, owner, "app_visibility_changed", NOW,
            detail="Owner touched external subject", source="dashboard",
            subject_user_id=external_subject, after={"public": False},
        )
        record_history(
            session, workspace, admin, "hosting_changed", NOW,
            detail="External admin touched external subject", source="dashboard",
            subject_user_id=external_subject,
        )
        record_history(
            session, workspace, member, "sign_in", NOW,
            detail="Member sign-in", source="dashboard", outcome="completed",
        )
        record_history(
            session, workspace, member, "sign_in", NOW,
            detail="Failed sign-in", source="dashboard", outcome="failed",
            actor_type="unauthenticated", subject_user_id=member,
        )
    _raw_event(
        database, workspace, admin, "domain_verified_automatically",
        "Automatic by external admin",
    )

    with database.read() as session:
        owner_export = audit_export(
            session, workspace, 0, "/workspace/audit/export", owner_view=True,
        )
        owner_events = json.loads(owner_export.body)["events"]
        by_detail = {event["detail"]: event for event in owner_events}
        external_member = by_detail["External admin revoked member"]
        assert external_member["actor_id"] is None
        assert external_member["actor_email"] == ADMIN_LABEL
        assert external_member["subject_user_id"] == member
        owner_external = by_detail["Owner touched external subject"]
        assert owner_external["actor_id"] == owner
        assert owner_external["subject_user_id"] is None
        admin_external = by_detail["External admin touched external subject"]
        assert admin_external["actor_id"] is None
        assert admin_external["actor_email"] == ADMIN_LABEL
        assert admin_external["subject_user_id"] is None
        automatic = by_detail["Automatic by external admin"]
        assert automatic["actor_id"] is None and automatic["subject_user_id"] is None

        admin_export = audit_export(
            session, workspace, 0, "/workspace/audit/export", owner_view=False,
        )
        admin_events = {
            event["detail"]: event for event in json.loads(admin_export.body)["events"]
        }
        assert admin_events["Owner touched external subject"]["subject_user_id"] == external_subject
        assert admin_events["External admin touched external subject"]["actor_id"] == admin
        assert admin_events["External admin touched external subject"]["subject_user_id"] == external_subject
        assert admin_events["Automatic by external admin"]["subject_user_id"] == admin

        table = audit_entries(session, workspace, 0, owner_view=True)
        display_by_detail = {event.detail: event for event in table.events}
        def subject_target(event):
            return dict(event.target_items).get("Subject account")
        assert subject_target(display_by_detail["Owner touched external subject"]) is None
        assert subject_target(display_by_detail["External admin revoked member"]) == f"#{member}"
        assert subject_target(display_by_detail["Automatic by external admin"]) is None

        # Searching a name or email cannot reveal masked actors or match the subject account.
        for filters, expected_details in (
            (AuditFilter(actor="admin"), []),
            (AuditFilter(actor="ADMIN@example.test"), []),
            (AuditFilter(actor="subject@example.test"), []),
            (AuditFilter(actor="Team Member"), ["Member sign-in"]),
            (AuditFilter(actor="TEAM.MEMBER@example.test"), ["Member sign-in"]),
            (AuditFilter(actor="name@example.test"), []),
        ):
            rows, _ = audit_page(
                session, workspace, 0, 100, owner_view=True, now=NOW,
                filters=filters,
            )
            details = [
                project_history(event, label)["detail"]
                for event, label in rows
            ]
            assert details == expected_details

        admin_rows, _ = audit_page(
            session, workspace, 0, 100, owner_view=False, now=NOW,
            filters=AuditFilter(actor="admin"),
        )
        assert len(admin_rows) == 2
        assert all(event.actor_id == admin for event, _ in admin_rows)
        all_owner_rows, _ = audit_page(
            session, workspace, 0, 100, owner_view=True, now=NOW,
        )
        authorized = visible_subject_ids(
            session, workspace, [event for event, _ in all_owner_rows],
        )
        assert member in authorized and external_subject not in authorized


def test_audit_export_csv_escapes_cells_and_preserves_json(database, monkeypatch):
    people = _seed_people(database)
    workspace = people["workspace"]
    owner = people["owner"]
    unicode_detail = 'Report café, "rev 1"\nReady'
    with database.write() as session:
        record_history(
            session, workspace, owner, "app_source_published", NOW,
            detail=unicode_detail, source="api", app_id=APP_A,
            source_version=2, operation_id=12,
            before={"public": True}, after={"public": False},
            credential_categories=["sessions", "app_keys"],
        )
        record_history(
            session, workspace, owner, "app_source_published", NOW,
            detail="=SUM(A1:A2)", source="api", app_id=APP_A, source_version=3,
        )
        record_history(
            session, workspace, owner, "app_source_published", NOW,
            detail="Plain third", source="api", app_id=APP_A, source_version=4,
        )
    formula_id = _raw_event(
        database, workspace, owner, "hosting_changed", "  @SUM(A1:A2)",
    )
    tab_id = _raw_event(
        database, workspace, owner, "hosting_changed", "\t=1+1",
    )
    other_id = _raw_event(
        database, workspace, owner, "hosting_changed",
        "=not-a-formula", when=NOW - timedelta(days=1),
    )

    with database.read() as session:
        filters = AuditFilter(app_id=APP_A, source="api")
        json_response = audit_export(
            session, workspace, 0, "/workspace/audit/export",
            owner_view=True, filters=filters,
        )
        payload = json.loads(json_response.body)
        assert set(payload) == {"workspace_id", "next", "events"}
        assert payload["workspace_id"] == workspace
        assert payload["next"] is None
        assert [event["source_version"] for event in payload["events"]] == [4, 3, 2]
        assert payload["events"][2]["detail"] == unicode_detail
        assert payload["events"][2]["before"] == {"public": True}
        assert payload["events"][2]["credential_categories"] == ["sessions", "app_keys"]
        assert json_response.headers["content-disposition"].endswith('.json"')

        csv_response = audit_export(
            session, workspace, 0, "/workspace/audit/export",
            owner_view=True, filters=filters, export_format="csv",
        )
        assert csv_response.headers["content-type"].startswith("text/csv")
        assert csv_response.headers["content-disposition"].endswith('.csv"')
        assert csv_response.headers["x-content-type-options"] == "nosniff"
        assert "no-store" in csv_response.headers["cache-control"]
        reader = csv.DictReader(io.StringIO(csv_response.body.decode("utf-8"), newline=""))
        assert reader.fieldnames == list(AUDIT_CSV_COLUMNS)
        rows = list(reader)
        assert len(rows) == 3
        assert rows[2]["detail"] == unicode_detail
        assert rows[2]["source"] == "api"
        assert rows[2]["app_id"] == APP_A
        assert rows[2]["source_version"] == "2"
        assert rows[2]["operation_id"] == "12"
        assert json.loads(rows[2]["before"]) == {"public": True}
        assert json.loads(rows[2]["after"]) == {"public": False}
        assert json.loads(rows[2]["credential_categories"]) == ["sessions", "app_keys"]
        assert rows[1]["detail"] == "'=SUM(A1:A2)"
        assert rows[0]["detail"] == "Plain third"

        all_csv = audit_export(
            session, workspace, 0, "/workspace/audit/export",
            owner_view=True, export_format="csv",
        )
        csv_rows = {
            int(row["id"]): row for row in csv.DictReader(
                io.StringIO(all_csv.body.decode("utf-8"), newline="")
            )
        }
        assert csv_rows[formula_id]["detail"] == "'  @SUM(A1:A2)"
        assert csv_rows[tab_id]["detail"] == "'\t=1+1"
        assert csv_rows[other_id]["detail"] == "'=not-a-formula"

        monkeypatch.setattr(audit_view, "AUDIT_EXPORT_SIZE", 2)
        for export_format in ("json", "csv"):
            response = audit_export(
                session, workspace, 0, "/workspace/audit/export",
                owner_view=True, filters=filters, export_format=export_format,
            )
            match = response.headers["link"]
            assert match.startswith("<") and match.endswith('>; rel="next"')
            url = match[1:-len('>; rel="next"')]
            assert urlsplit(url).path == "/workspace/audit/export"
            if export_format == "json":
                page = json.loads(response.body)
                assert page["next"] == url
                before = str(page["events"][-1]["id"])
            else:
                page_rows = list(csv.DictReader(
                    io.StringIO(response.body.decode("utf-8"), newline="")
                ))
                assert len(page_rows) == 2
                before = page_rows[-1]["id"]
            assert parse_qs(urlsplit(url).query) == {
                "before": [before],
                "format": [export_format],
                "source": ["api"],
                "app_id": [APP_A],
            }


def test_visible_subject_lookup_is_bounded_to_workspace_accounts(database):
    people = _seed_people(database)
    workspace = people["workspace"]
    owner = people["owner"]
    with database.write() as session:
        record_history(
            session, workspace, owner, "member_removed", NOW,
            detail="Removed", subject_user_id=people["external_subject"],
        )
    with database.read() as session:
        event = session.scalars(select(models.WorkspaceAdminEvent)).one()
        assert audit_module.history_subject_id(event) == people["external_subject"]
        assert visible_subject_ids(session, workspace, [event]) == frozenset()
        projected = project_history(
            event, "owner@example.test", visible_subject_ids=frozenset(),
        )
        assert projected["subject_user_id"] is None


def test_malformed_subject_and_text_cannot_break_audit_export(database):
    people = _seed_people(database)
    workspace, owner = people["workspace"], people["owner"]
    _raw_event(
        database, workspace, owner, "sign_in",
        r'easley-audit:{"version":1,"actor_type":"unauthenticated","outcome":"failed",'
        r'"subject_user_id":9223372036854775808,"detail":"\ud800","hostname":"\ud800"}',
    )
    with database.read() as session:
        response = audit_export(
            session, workspace, 0, "/workspace/audit/export", owner_view=True,
            filters=AuditFilter(outcome="failed"),
        )
        [event] = json.loads(response.body)["events"]
        assert event["subject_user_id"] is None and event["detail"] == ""
        assert "hostname" not in event
