"""Workspace directory entries backed by constructed SQLAlchemy statements."""

from __future__ import annotations

import secrets
import unicodedata
from datetime import datetime
from email.headerregistry import Address

from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session

from ..identity.credentials import stamp
from ..store.database import Database
from ..store.models import DirectoryEntry as DirectoryRow
from .access import require_workspace_record_access
from .errors import DirectoryArchived, DirectoryConflict, DirectoryInput, NotFound
from .models import (
    DIRECTORY_COMPANY,
    DIRECTORY_PERSON,
    RECORD_ID,
    DirectoryEntry,
    DirectoryFields,
    WorkspaceAppSession,
    parse_timestamp,
    stored_timestamp,
)

DIRECTORY_PAGE_MAX = 100


def create_directory_entry(
    database: Database,
    workspace_id: int,
    actor_id: int,
    kind: str,
    fields: DirectoryFields,
    now: datetime,
    *,
    scope: WorkspaceAppSession | None = None,
) -> DirectoryEntry:
    """Create a person or company for a current member."""

    cleaned = clean_directory_fields(kind, fields)
    with database.write() as session:
        require_workspace_record_access(session, workspace_id, actor_id, scope)
        return insert_directory_entry(
            session, workspace_id, kind, cleaned, now
        )


def insert_directory_entry(
    session: Session,
    workspace_id: int,
    kind: str,
    fields: DirectoryFields,
    now: datetime,
) -> DirectoryEntry:
    """Insert an entry in the caller's transaction after validating its link."""

    check_directory_company(session, workspace_id, fields.company_id)
    entry_id = new_workspace_record_id()
    stamp_value = stamp(now)
    row = session.scalars(
        insert(DirectoryRow)
        .values(
            workspace_id=workspace_id,
            kind=kind,
            id=entry_id,
            name=fields.name,
            email=fields.email,
            phone=fields.phone,
            company_id=fields.company_id or None,
            revision=1,
            created_at=stamp_value,
            updated_at=stamp_value,
        )
        .returning(DirectoryRow)
    ).one()
    return directory_value(row)


def update_directory_entry(
    database: Database,
    workspace_id: int,
    actor_id: int,
    kind: str,
    entry_id: str,
    revision: int,
    fields: DirectoryFields,
    now: datetime,
    *,
    scope: WorkspaceAppSession | None = None,
) -> DirectoryEntry:
    """Replace an active entry's fields at the expected revision."""

    cleaned = clean_directory_fields(kind, fields)
    return _change_directory(
        database,
        workspace_id,
        actor_id,
        kind,
        entry_id,
        revision,
        cleaned,
        now,
        scope,
    )


def archive_directory_entry(
    database: Database,
    workspace_id: int,
    actor_id: int,
    kind: str,
    entry_id: str,
    revision: int,
    now: datetime,
    *,
    scope: WorkspaceAppSession | None = None,
) -> DirectoryEntry:
    """Archive an entry while retaining its ID and existing links."""

    return _change_directory(
        database,
        workspace_id,
        actor_id,
        kind,
        entry_id,
        revision,
        None,
        now,
        scope,
    )


def _change_directory(
    database: Database,
    workspace_id: int,
    actor_id: int,
    kind: str,
    entry_id: str,
    revision: int,
    fields: DirectoryFields | None,
    now: datetime,
    scope: WorkspaceAppSession | None,
) -> DirectoryEntry:
    if not valid_directory_kind(kind) or not valid_directory_id(entry_id) or revision < 1:
        raise DirectoryInput
    with database.write() as session:
        require_workspace_record_access(session, workspace_id, actor_id, scope)
        before = directory_row_by_id(session, workspace_id, kind, entry_id)
        if before.revision != revision:
            raise DirectoryConflict
        if before.archived_at is not None:
            raise DirectoryArchived
        stamp_value = stamp(now)
        target = (
            DirectoryRow.workspace_id == workspace_id,
            DirectoryRow.kind == kind,
            DirectoryRow.id == entry_id,
        )
        if fields is None:
            statement = (
                update(DirectoryRow)
                .where(*target)
                .values(
                    archived_at=stamp_value,
                    updated_at=stamp_value,
                    revision=DirectoryRow.revision + 1,
                )
                .returning(DirectoryRow)
            )
        else:
            if fields.company_id != (before.company_id or ""):
                check_directory_company(session, workspace_id, fields.company_id)
            statement = (
                update(DirectoryRow)
                .where(*target)
                .values(
                    name=fields.name,
                    email=fields.email,
                    phone=fields.phone,
                    company_id=fields.company_id or None,
                    updated_at=stamp_value,
                    revision=DirectoryRow.revision + 1,
                )
                .returning(DirectoryRow)
            )
        return directory_value(session.scalars(statement).one())


def directory_entry_by_id(
    database: Database,
    workspace_id: int,
    actor_id: int,
    kind: str,
    entry_id: str,
    *,
    scope: WorkspaceAppSession | None = None,
) -> DirectoryEntry:
    """Read an entry, including an archived one, for a current member."""

    if not valid_directory_kind(kind) or not valid_directory_id(entry_id):
        raise DirectoryInput
    with database.read() as session:
        require_workspace_record_access(session, workspace_id, actor_id, scope)
        return directory_value(
            directory_row_by_id(session, workspace_id, kind, entry_id)
        )


def list_directory_entries(
    database: Database,
    workspace_id: int,
    actor_id: int,
    kind: str,
    after_id: str,
    limit: int,
    *,
    scope: WorkspaceAppSession | None = None,
) -> list[DirectoryEntry]:
    """Return active entries of one kind ordered by ID for bounded paging."""

    if (
        not valid_directory_kind(kind)
        or (after_id and not valid_directory_id(after_id))
        or limit < 1
        or limit > DIRECTORY_PAGE_MAX
    ):
        raise DirectoryInput
    return _list_directory_page(
        database, workspace_id, actor_id, kind, "", after_id, limit, scope
    )


def list_directory_contacts_by_company(
    database: Database,
    workspace_id: int,
    actor_id: int,
    company_id: str,
    after_id: str,
    limit: int,
    *,
    scope: WorkspaceAppSession | None = None,
) -> list[DirectoryEntry]:
    """Return active people, optionally restricted to one company."""

    if (
        (company_id and not valid_directory_id(company_id))
        or (after_id and not valid_directory_id(after_id))
        or limit < 1
        or limit > DIRECTORY_PAGE_MAX
    ):
        raise DirectoryInput
    return _list_directory_page(
        database,
        workspace_id,
        actor_id,
        DIRECTORY_PERSON,
        company_id,
        after_id,
        limit,
        scope,
    )


def _list_directory_page(
    database: Database,
    workspace_id: int,
    actor_id: int,
    kind: str,
    company_id: str,
    after_id: str,
    limit: int,
    scope: WorkspaceAppSession | None,
) -> list[DirectoryEntry]:
    statement = select(DirectoryRow).where(
        DirectoryRow.workspace_id == workspace_id,
        DirectoryRow.kind == kind,
        DirectoryRow.archived_at.is_(None),
        DirectoryRow.id > after_id,
    )
    if company_id:
        statement = statement.where(DirectoryRow.company_id == company_id)
    statement = statement.order_by(DirectoryRow.id).limit(limit)
    with database.read() as session:
        require_workspace_record_access(session, workspace_id, actor_id, scope)
        return [directory_value(row) for row in session.scalars(statement)]


def directory_row_by_id(
    session: Session, workspace_id: int, kind: str, entry_id: str
) -> DirectoryRow:
    row = session.scalars(
        select(DirectoryRow).where(
            DirectoryRow.workspace_id == workspace_id,
            DirectoryRow.kind == kind,
            DirectoryRow.id == entry_id,
        )
    ).one_or_none()
    if row is None:
        raise NotFound
    return row


def check_directory_company(
    session: Session, workspace_id: int, company_id: str
) -> None:
    if not company_id:
        return
    active = session.scalar(
        select(DirectoryRow.id).where(
            DirectoryRow.workspace_id == workspace_id,
            DirectoryRow.kind == DIRECTORY_COMPANY,
            DirectoryRow.id == company_id,
            DirectoryRow.archived_at.is_(None),
        )
    )
    if active is None:
        raise NotFound


def directory_value(row: DirectoryRow) -> DirectoryEntry:
    return DirectoryEntry(
        id=row.id,
        kind=row.kind,
        name=row.name,
        email=row.email,
        phone=row.phone,
        company_id=row.company_id or "",
        revision=row.revision,
        created_at=stored_timestamp(row.created_at),
        updated_at=stored_timestamp(row.updated_at),
        archived_at=parse_timestamp(row.archived_at),
    )


def clean_directory_fields(kind: str, fields: DirectoryFields) -> DirectoryFields:
    cleaned = DirectoryFields(
        name=fields.name.strip(),
        email=fields.email.strip(),
        phone=fields.phone.strip(),
        company_id=fields.company_id,
    )
    if (
        not valid_directory_kind(kind)
        or not cleaned.name
        or _byte_length(cleaned.name) > 200
        or _byte_length(cleaned.email) > 254
        or _byte_length(cleaned.phone) > 64
        or (
            cleaned.company_id
            and (kind != DIRECTORY_PERSON or not valid_directory_id(cleaned.company_id))
        )
    ):
        raise DirectoryInput
    for text in (cleaned.name, cleaned.email, cleaned.phone):
        if not _valid_plain_text(text):
            raise DirectoryInput
    if cleaned.email and not _valid_email(cleaned.email):
        raise DirectoryInput
    return cleaned


def valid_directory_kind(kind: str) -> bool:
    return kind in (DIRECTORY_PERSON, DIRECTORY_COMPANY)


def valid_directory_id(entry_id: str) -> bool:
    return isinstance(entry_id, str) and RECORD_ID.fullmatch(entry_id) is not None


def new_workspace_record_id() -> str:
    return secrets.token_hex(16)


def _valid_plain_text(text: str) -> bool:
    return all(unicodedata.category(char) != "Cc" for char in text)


def _valid_email(text: str) -> bool:
    try:
        address = Address(addr_spec=text)
    except Exception:
        return False
    return address.addr_spec == text and address.display_name == ""


def _byte_length(text: str) -> int:
    return len(text.encode("utf-8"))
