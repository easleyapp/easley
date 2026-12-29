"""Typed values returned by and passed to workspace record operations."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Callable

DIRECTORY_PERSON = "person"
DIRECTORY_COMPANY = "company"

CRM_STAGE_NEW = "new"
CRM_STAGE_IN_PROGRESS = "in_progress"
CRM_STAGE_WON = "won"
CRM_STAGE_LOST = "lost"

RECORD_ID = re.compile(r"[0-9a-f]{32}\Z")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)


@dataclass(frozen=True, slots=True)
class DirectoryFields:
    """Editable contact details; a company identifier links only a person."""

    name: str = ""
    email: str = ""
    phone: str = ""
    company_id: str = ""


@dataclass(frozen=True, slots=True)
class DirectoryEntry:
    """One workspace-owned person or company."""

    id: str
    kind: str
    name: str
    email: str
    phone: str
    company_id: str
    revision: int
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None


@dataclass(frozen=True, slots=True)
class CRMDeal:
    """A workspace sales opportunity linked to one directory person."""

    id: str
    title: str
    contact_id: str
    stage: str
    note: str
    revision: int
    creator_id: int
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class NewCRMDeal:
    """A new deal; an empty stage defaults to new."""

    title: str = ""
    contact_id: str = ""
    stage: str = ""
    note: str = ""


@dataclass(frozen=True, slots=True)
class CRMDealChanges:
    """Fields a patch may send; a None field keeps the stored value."""

    title: str | None = None
    stage: str | None = None
    note: str | None = None


@dataclass(frozen=True, slots=True)
class CustomDomainBinding:
    """The exact verified custom hostname binding from the gateway lookup."""

    binding_id: str
    group_id: str
    hostname: str
    app_id: str
    workspace_id: int
    generation: int
    serving: bool = False
    redirect_to: str = ""


@dataclass(frozen=True, slots=True)
class WorkspaceAppSession:
    """App-origin authority rechecked inside every workspace-record transaction."""

    app_id: str
    control_revision: int
    session_id: str
    host: str
    now: datetime | Callable[[], datetime]
    custom_binding: CustomDomainBinding | None = None

    def current_time(self) -> datetime:
        return self.now() if callable(self.now) else self.now


def parse_timestamp(value: str | None) -> datetime | None:
    """Decode a stored RFC3339 timestamp, treating an invalid value as absent."""

    if not value or TIMESTAMP.fullmatch(value) is None:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def stored_timestamp(value: str | None) -> datetime:
    parsed = parse_timestamp(value)
    return parsed if parsed is not None else datetime(1, 1, 1, tzinfo=UTC)
