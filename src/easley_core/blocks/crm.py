"""Workspace Customers deals linked to directory contacts."""

from __future__ import annotations

import unicodedata
from datetime import datetime

from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session

from ..identity.credentials import stamp
from ..json_encoding import fingerprint
from ..store.database import Database
from ..store.models import CrmDeal as CrmDealRow
from .access import require_workspace_record_access
from .directory import directory_row_by_id, new_workspace_record_id, valid_directory_id
from .errors import (
    CRMInput,
    CRMRequest,
    CRMRevision,
    DirectoryArchived,
    NotFound,
)
from .models import (
    CRM_STAGE_IN_PROGRESS,
    CRM_STAGE_LOST,
    CRM_STAGE_NEW,
    CRM_STAGE_WON,
    CRMDeal,
    CRMDealChanges,
    DIRECTORY_PERSON,
    NewCRMDeal,
    WorkspaceAppSession,
    stored_timestamp,
)

CRM_PAGE_MAX = 100


def create_crm_deal(
    database: Database,
    workspace_id: int,
    actor_id: int,
    request_id: str,
    deal: NewCRMDeal,
    now: datetime,
    *,
    scope: WorkspaceAppSession | None = None,
) -> str:
    """Create a deal for an active person, replaying an identical request."""

    cleaned = _clean_new_deal(deal)
    if (
        not isinstance(request_id, str)
        or not 0 < len(request_id) <= 128
        or not all(" " < char <= "~" for char in request_id)
    ):
        raise CRMInput
    digest = fingerprint(
        {
            "Title": cleaned.title,
            "ContactID": cleaned.contact_id,
            "Stage": cleaned.stage,
            "Note": cleaned.note,
        }
    )
    with database.write() as session:
        require_workspace_record_access(session, workspace_id, actor_id, scope)
        existing = session.execute(
            select(CrmDealRow.id, CrmDealRow.fingerprint).where(
                CrmDealRow.workspace_id == workspace_id,
                CrmDealRow.creator_id == actor_id,
                CrmDealRow.request_id == request_id,
            )
        ).one_or_none()
        if existing is not None:
            if existing.fingerprint != digest:
                raise CRMRequest
            return existing.id
        contact = directory_row_by_id(
            session, workspace_id, DIRECTORY_PERSON, cleaned.contact_id
        )
        if contact.archived_at is not None:
            raise DirectoryArchived
        deal_id = new_workspace_record_id()
        stamp_value = stamp(now)
        session.execute(
            insert(CrmDealRow).values(
                workspace_id=workspace_id,
                id=deal_id,
                title=cleaned.title,
                contact_id=cleaned.contact_id,
                stage=cleaned.stage,
                note=cleaned.note,
                revision=1,
                creator_id=actor_id,
                request_id=request_id,
                fingerprint=digest,
                created_at=stamp_value,
                updated_at=stamp_value,
            )
        )
        return deal_id


def crm_deal_by_id(
    database: Database,
    workspace_id: int,
    actor_id: int,
    deal_id: str,
    *,
    scope: WorkspaceAppSession | None = None,
) -> CRMDeal:
    """Read a deal for a current member of its workspace."""

    if not valid_directory_id(deal_id):
        raise CRMInput
    with database.read() as session:
        require_workspace_record_access(session, workspace_id, actor_id, scope)
        return deal_value(deal_row_by_id(session, workspace_id, deal_id))


def list_crm_deals(
    database: Database,
    workspace_id: int,
    actor_id: int,
    stage: str,
    contact_id: str,
    after_id: str,
    limit: int,
    *,
    scope: WorkspaceAppSession | None = None,
) -> list[CRMDeal]:
    """Return a bounded deal page, optionally filtered by stage and contact."""

    if (
        (after_id and not valid_directory_id(after_id))
        or (contact_id and not valid_directory_id(contact_id))
        or (stage and not valid_crm_stage(stage))
        or limit < 1
        or limit > CRM_PAGE_MAX
    ):
        raise CRMInput
    statement = select(CrmDealRow).where(
        CrmDealRow.workspace_id == workspace_id,
        CrmDealRow.id > after_id,
    )
    if stage:
        statement = statement.where(CrmDealRow.stage == stage)
    if contact_id:
        statement = statement.where(CrmDealRow.contact_id == contact_id)
    statement = statement.order_by(CrmDealRow.id).limit(limit)
    with database.read() as session:
        require_workspace_record_access(session, workspace_id, actor_id, scope)
        return [deal_value(row) for row in session.scalars(statement)]


def patch_crm_deal(
    database: Database,
    workspace_id: int,
    actor_id: int,
    deal_id: str,
    revision: int,
    changes: CRMDealChanges,
    now: datetime,
    *,
    scope: WorkspaceAppSession | None = None,
) -> CRMDeal:
    """Update supplied fields at the expected revision and keep the rest."""

    if not valid_directory_id(deal_id) or revision < 1:
        raise CRMInput
    with database.write() as session:
        require_workspace_record_access(session, workspace_id, actor_id, scope)
        current = deal_row_by_id(session, workspace_id, deal_id)
        if current.revision != revision:
            raise CRMRevision
        title = current.title
        stage = current.stage
        note = current.note
        if changes.title is not None:
            title = changes.title.strip()
        if changes.stage is not None:
            stage = changes.stage.strip()
        if changes.note is not None:
            note = changes.note.strip()
        if (
            not valid_crm_text(title, 200, multiline=False, allow_empty=False)
            or not valid_crm_stage(stage)
            or not valid_crm_text(note, 4096, multiline=True, allow_empty=True)
        ):
            raise CRMInput
        if title == current.title and stage == current.stage and note == current.note:
            return deal_value(current)
        row = session.scalars(
            update(CrmDealRow)
            .where(
                CrmDealRow.workspace_id == workspace_id,
                CrmDealRow.id == deal_id,
            )
            .values(
                title=title,
                stage=stage,
                note=note,
                revision=CrmDealRow.revision + 1,
                updated_at=stamp(now),
            )
            .returning(CrmDealRow)
        ).one()
        return deal_value(row)


def deal_row_by_id(session: Session, workspace_id: int, deal_id: str) -> CrmDealRow:
    row = session.scalars(
        select(CrmDealRow).where(
            CrmDealRow.workspace_id == workspace_id,
            CrmDealRow.id == deal_id,
        )
    ).one_or_none()
    if row is None:
        raise NotFound
    return row


def deal_value(row: CrmDealRow) -> CRMDeal:
    return CRMDeal(
        id=row.id,
        title=row.title,
        contact_id=row.contact_id,
        stage=row.stage,
        note=row.note,
        revision=row.revision,
        creator_id=row.creator_id,
        created_at=stored_timestamp(row.created_at),
        updated_at=stored_timestamp(row.updated_at),
    )


def _clean_new_deal(deal: NewCRMDeal) -> NewCRMDeal:
    title = deal.title.strip()
    stage = deal.stage.strip() or CRM_STAGE_NEW
    note = deal.note.strip()
    if (
        not valid_directory_id(deal.contact_id)
        or not valid_crm_text(title, 200, multiline=False, allow_empty=False)
        or not valid_crm_stage(stage)
        or not valid_crm_text(note, 4096, multiline=True, allow_empty=True)
    ):
        raise CRMInput
    return NewCRMDeal(
        title=title,
        contact_id=deal.contact_id,
        stage=stage,
        note=note,
    )


def valid_crm_stage(stage: str) -> bool:
    return stage in (
        CRM_STAGE_NEW,
        CRM_STAGE_IN_PROGRESS,
        CRM_STAGE_WON,
        CRM_STAGE_LOST,
    )


def valid_crm_text(
    text: str, limit: int, *, multiline: bool, allow_empty: bool
) -> bool:
    if text == "":
        return allow_empty
    if len(text.encode("utf-8")) > limit:
        return False
    for char in text:
        if unicodedata.category(char) == "Cc" and not (
            multiline and char in "\r\n\t"
        ):
            return False
    return True
