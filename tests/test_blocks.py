"""Backend checks for shared workspace records and app-origin authority."""

from __future__ import annotations

from datetime import datetime, timedelta
from json import loads
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from easley_core.blocks import (
    CRMDealChanges,
    CRMRequest,
    CRMRevision,
    CustomDomainBinding,
    DirectoryArchived,
    DirectoryConflict,
    DirectoryFields,
    NewCRMDeal,
    NotFound,
    DIRECTORY_COMPANY,
    DIRECTORY_PERSON,
    WorkspaceAppSession,
    archive_directory_entry,
    create_crm_deal,
    create_directory_entry,
    crm_deal_by_id,
    directory_entry_by_id,
    list_crm_deals,
    list_directory_contacts_by_company,
    list_directory_entries,
    patch_crm_deal,
)
from easley_core.identity.credentials import hash_secret
from easley_core.store.database import Database
from easley_core.store.models import (
    App,
    CustomDomain,
    Session as SessionRow,
)


def load_fixture(reference: Path, tmp_path: Path) -> tuple[Path, dict]:
    path = tmp_path / "core.db"
    path.write_bytes((reference / "core.db").read_bytes())
    return path, loads((reference / "credentials.json").read_text())


def fixture_clock(metadata: dict) -> datetime:
    return datetime.fromisoformat(metadata["generated_at"])


def app_scope(
    database: Database,
    metadata: dict,
    app_name: str,
    session_name: str,
) -> tuple[App, WorkspaceAppSession]:
    view = next(app for app in metadata["apps"] if app["name"] == app_name)
    session = metadata["sessions"][session_name]
    with database.read() as session_db:
        app = session_db.scalars(select(App).where(App.id == view["id"])).one()
        scope = WorkspaceAppSession(
            app_id=app.id,
            control_revision=app.control_revision,
            session_id=hash_secret(session["session_id"]),
            host=app.origin,
            now=lambda: fixture_clock(metadata) + timedelta(minutes=30),
        )
        return app, scope


def actor_id(metadata: dict, email: str) -> int:
    return next(user["id"] for user in metadata["users"] if user["email"] == email)


def test_shared_records_read_write_and_replay(
    core_sample, tmp_path
):
    path, metadata = load_fixture(core_sample, tmp_path)
    now = fixture_clock(metadata)
    database = Database(path)
    try:
        app, scope = app_scope(database, metadata, "acme-portal", "app-origin")
        workspace, actor = app.workspace_id, actor_id(metadata, "creator@acme.test")

        companies = list_directory_entries(
            database, workspace, actor, DIRECTORY_COMPANY, "", 10, scope=scope
        )
        assert [(entry.name, entry.email, entry.phone) for entry in companies] == [
            ("Acme Fixture Co", "hello@acme.test", "+1-555-0100")
        ]
        company = companies[0]
        contacts = list_directory_contacts_by_company(
            database, workspace, actor, company.id, "", 10, scope=scope
        )
        assert [(entry.name, entry.company_id) for entry in contacts] == [
            ("Ada Fixture", company.id)
        ]
        person = contacts[0]

        deal = list_crm_deals(database, workspace, actor, "", "", "", 10, scope=scope)[0]
        assert (deal.title, deal.stage, deal.note, deal.revision) == (
            "Fixture deal",
            "in_progress",
            "Contacted by the fixture.",
            2,
        )

        # An identical retry returns the deal already in the fixture.
        assert (
            create_crm_deal(
                database,
                workspace,
                actor,
                "fixture-deal-1",
                NewCRMDeal(
                    title="Fixture deal",
                    contact_id=person.id,
                    stage="new",
                    note="Created by the reference generator.",
                ),
                now + timedelta(minutes=1),
                scope=scope,
            )
            == deal.id
        )
        with pytest.raises(CRMRequest):
            create_crm_deal(
                database,
                workspace,
                actor,
                "fixture-deal-1",
                NewCRMDeal(title="Changed", contact_id=person.id, stage="new"),
                now + timedelta(minutes=1),
                scope=scope,
            )

        created_company = create_directory_entry(
            database,
            workspace,
            actor,
            DIRECTORY_COMPANY,
            DirectoryFields(name="Second Co", email="second@acme.test"),
            now + timedelta(minutes=2),
            scope=scope,
        )
        created_person = create_directory_entry(
            database,
            workspace,
            actor,
            DIRECTORY_PERSON,
            DirectoryFields(name="Second Person", company_id=created_company.id),
            now + timedelta(minutes=3),
            scope=scope,
        )
        assert created_person.company_id == created_company.id
        deal_id = create_crm_deal(
            database,
            workspace,
            actor,
            "block-deal-1",
            NewCRMDeal(title="Second deal", contact_id=created_person.id),
            now + timedelta(minutes=8),
            scope=scope,
        )
        patched = patch_crm_deal(
            database,
            workspace,
            actor,
            deal_id,
            1,
            CRMDealChanges(stage="won", note="Closed by the test."),
            now + timedelta(minutes=9),
            scope=scope,
        )
        assert (patched.stage, patched.note, patched.revision) == (
            "won",
            "Closed by the test.",
            2,
        )
        with pytest.raises(CRMRevision):
            patch_crm_deal(
                database,
                workspace,
                actor,
                deal_id,
                1,
                CRMDealChanges(note="Stale"),
                now + timedelta(minutes=10),
                scope=scope,
            )

        archived = archive_directory_entry(
            database,
            workspace,
            actor,
            DIRECTORY_PERSON,
            created_person.id,
            created_person.revision,
            now + timedelta(minutes=10),
            scope=scope,
        )
        assert archived.archived_at is not None
        with pytest.raises(DirectoryConflict):
            archive_directory_entry(
                database,
                workspace,
                actor,
                DIRECTORY_PERSON,
                created_person.id,
                created_person.revision,
                now + timedelta(minutes=11),
                scope=scope,
            )
        assert directory_entry_by_id(
            database, workspace, actor, DIRECTORY_PERSON, created_person.id, scope=scope
        ).archived_at is not None
        with pytest.raises(DirectoryArchived):
            create_crm_deal(
                database,
                workspace,
                actor,
                "archived-deal",
                NewCRMDeal(title="Archived", contact_id=created_person.id),
                now + timedelta(minutes=11),
                scope=scope,
            )
        assert crm_deal_by_id(database, workspace, actor, deal_id, scope=scope).revision == 2
    finally:
        database.close()


def test_access_rechecks_the_private_app_and_session_inside_each_transaction(
    core_sample, tmp_path
):
    path, metadata = load_fixture(core_sample, tmp_path)
    now = fixture_clock(metadata)
    database = Database(path)
    try:
        app, scope = app_scope(database, metadata, "acme-portal", "app-origin")
        workspace, actor = app.workspace_id, actor_id(metadata, "creator@acme.test")
        deal = list_crm_deals(database, workspace, actor, "", "", "", 10, scope=scope)[0]

        changes = (
            ("public", {"public": 1}, {"public": 0}),
            ("stopped", {"desired": "stopped"}, {"desired": "running"}),
            (
                "new control revision",
                {"control_revision": app.control_revision + 1},
                {"control_revision": app.control_revision},
            ),
        )
        for _, revoke, restore in changes:
            with database.write() as session:
                row = session.get(App, app.id)
                for field, value in revoke.items():
                    setattr(row, field, value)
            with pytest.raises(NotFound):
                list_crm_deals(database, workspace, actor, "", "", "", 10, scope=scope)
            with pytest.raises(NotFound):
                patch_crm_deal(
                    database,
                    workspace,
                    actor,
                    deal.id,
                    deal.revision,
                    CRMDealChanges(note="Refused"),
                    now + timedelta(minutes=1),
                    scope=scope,
                )
            with database.write() as session:
                row = session.get(App, app.id)
                for field, value in restore.items():
                    setattr(row, field, value)

        with database.write() as session:
            session.execute(
                delete(SessionRow).where(SessionRow.id == scope.session_id)
            )
        with pytest.raises(NotFound):
            list_crm_deals(database, workspace, actor, "", "", "", 10, scope=scope)
        with pytest.raises(NotFound):
            crm_deal_by_id(
                database,
                workspace,
                actor,
                deal.id,
                scope=scope,
            )

        # The custom hostname path rechecks the binding generation and evidence.
        _, custom_scope = app_scope(database, metadata, "studio-site", "custom-origin")
        custom = metadata["custom_domain"]
        studio = next(
            item for item in metadata["apps"] if item["name"] == "studio-site"
        )
        binding = CustomDomainBinding(
            binding_id=custom["domain_id"],
            group_id=custom["group_id"],
            hostname=custom["hostname"],
            app_id=studio["id"],
            workspace_id=2,
            generation=custom["generation"],
        )
        custom_scope = WorkspaceAppSession(
            app_id=custom_scope.app_id,
            control_revision=custom_scope.control_revision,
            session_id=custom_scope.session_id,
            host=custom["hostname"],
            now=lambda: now + timedelta(minutes=30),
            custom_binding=binding,
        )
        assert list_crm_deals(
            database, 2, 4, "", "", "", 10, scope=custom_scope
        ) == []
        with database.write() as session:
            domain = session.get(CustomDomain, binding.binding_id)
            domain.serving_evidence_at = (now - timedelta(days=2)).isoformat()
        with pytest.raises(NotFound):
            list_crm_deals(database, 2, 4, "", "", "", 10, scope=custom_scope)
    finally:
        database.close()
