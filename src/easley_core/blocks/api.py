"""Transport-neutral adapter for the reserved app-origin record routes.

Host dispatch, origin checks and the app-origin cookie stay with the gateway.
This adapter maps an already-authorized method, path, query and JSON body to
the workspace record operations and returns a JSON-ready response.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, is_dataclass
from datetime import UTC, datetime
from typing import Any, Callable, Mapping, Sequence

from ..identity.credentials import stamp
from ..store.database import Database
from .crm import create_crm_deal, crm_deal_by_id, list_crm_deals, patch_crm_deal
from .directory import (
    DIRECTORY_COMPANY,
    DIRECTORY_PERSON,
    DirectoryFields,
    archive_directory_entry,
    create_directory_entry,
    directory_entry_by_id,
    list_directory_contacts_by_company,
    list_directory_entries,
    update_directory_entry,
)
from .errors import BlockError, MethodNotAllowed, NotFound, WorkspaceRecordInput
from .models import CRMDealChanges, NewCRMDeal, WorkspaceAppSession

BLOCKS_PREFIX = "/__easley/blocks/v1"
PAGE_DEFAULT = 50
PAGE_MAX = 100


@dataclass(frozen=True, slots=True)
class BlockResponse:
    """One adapter result; payload is already JSON-ready."""

    status: int
    payload: Any
    allow: str = ""


class WorkspaceBlocks:
    """Apply the app-origin workspace record contract for one member."""

    def __init__(
        self,
        database: Database,
        workspace_id: int,
        actor_id: int,
        *,
        scope: WorkspaceAppSession | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.database = database
        self.workspace_id = workspace_id
        self.actor_id = actor_id
        self.scope = scope
        self.now = now or (lambda: datetime.now(UTC))

    def handle(
        self,
        method: str,
        path: str,
        query: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        body: Any = None,
    ) -> BlockResponse:
        try:
            return self._dispatch(method.upper(), path, _query_map(query), body)
        except BlockError as error:
            return BlockResponse(
                status=error.status,
                allow=error.allow if isinstance(error, MethodNotAllowed) else "",
                payload={
                    "error": {
                        "code": error.code,
                        "message": error.message,
                    }
                },
            )

    def _dispatch(
        self,
        method: str,
        path: str,
        query: dict[str, str],
        body: Any,
    ) -> BlockResponse:
        inner = path.split("?", 1)[0]
        if inner.startswith(BLOCKS_PREFIX):
            inner = inner[len(BLOCKS_PREFIX) :]
        inner = inner.lstrip("/")

        if inner == "crm/deals":
            return self._deals_collection(method, query, body)
        if inner.startswith("crm/deals/"):
            return self._deal_item(method, inner, body)

        for segment, kind in (
            ("directory/contacts", DIRECTORY_PERSON),
            ("directory/companies", DIRECTORY_COMPANY),
        ):
            if inner == segment:
                return self._directory_collection(method, kind, query, body)
            if inner.startswith(segment + "/"):
                return self._directory_item(method, kind, inner, body)

        raise NotFound

    def _deals_collection(
        self, method: str, query: dict[str, str], body: Any
    ) -> BlockResponse:
        _method(method, ("GET", "POST"))
        if method == "GET":
            limit, _ = _page(query, ("stage", "contact_id"))
            deals = list_crm_deals(
                self.database,
                self.workspace_id,
                self.actor_id,
                query.get("stage", ""),
                query.get("contact_id", ""),
                query.get("after", ""),
                limit,
                scope=self.scope,
            )
            return BlockResponse(200, {"deals": _jsonable(deals)})
        data = _body(body, {"request_id", "title", "contact_id", "stage", "note"})
        deal_id = create_crm_deal(
            self.database,
            self.workspace_id,
            self.actor_id,
            _text(data.get("request_id")),
            NewCRMDeal(
                title=_text(data.get("title")),
                contact_id=_text(data.get("contact_id")),
                stage=_text(data.get("stage")),
                note=_text(data.get("note")),
            ),
            self.now(),
            scope=self.scope,
        )
        return BlockResponse(201, {"id": deal_id})

    def _deal_item(self, method: str, inner: str, body: Any) -> BlockResponse:
        parts = inner.split("/")[2:]
        if len(parts) != 1 or not parts[0]:
            raise NotFound
        deal_id = parts[0]
        _method(method, ("GET", "PATCH"))
        if method == "GET":
            deal = crm_deal_by_id(
                self.database,
                self.workspace_id,
                self.actor_id,
                deal_id,
                scope=self.scope,
            )
            return BlockResponse(200, _jsonable(deal))
        data = _body(body, {"revision", "title", "stage", "note"})
        changes = CRMDealChanges(
            title=_optional_text(data, "title"),
            stage=_optional_text(data, "stage"),
            note=_optional_text(data, "note"),
        )
        deal = patch_crm_deal(
            self.database,
            self.workspace_id,
            self.actor_id,
            deal_id,
            _integer(data.get("revision")),
            changes,
            self.now(),
            scope=self.scope,
        )
        return BlockResponse(200, _jsonable(deal))

    def _directory_collection(
        self, method: str, kind: str, query: dict[str, str], body: Any
    ) -> BlockResponse:
        _method(method, ("GET", "POST"))
        if method == "GET":
            limit, _ = _page(query, ("company_id",) if kind == DIRECTORY_PERSON else ())
            if kind == DIRECTORY_PERSON:
                entries = list_directory_contacts_by_company(
                    self.database,
                    self.workspace_id,
                    self.actor_id,
                    query.get("company_id", ""),
                    query.get("after", ""),
                    limit,
                    scope=self.scope,
                )
            else:
                entries = list_directory_entries(
                    self.database,
                    self.workspace_id,
                    self.actor_id,
                    kind,
                    query.get("after", ""),
                    limit,
                    scope=self.scope,
                )
            return BlockResponse(200, {"entries": _jsonable(entries)})
        data = _body(body, {"name", "email", "phone", "company_id"})
        entry = create_directory_entry(
            self.database,
            self.workspace_id,
            self.actor_id,
            kind,
            _directory_fields(data),
            self.now(),
            scope=self.scope,
        )
        return BlockResponse(201, _jsonable(entry))

    def _directory_item(
        self, method: str, kind: str, inner: str, body: Any
    ) -> BlockResponse:
        prefix = "directory/contacts/" if kind == DIRECTORY_PERSON else "directory/companies/"
        entry_id = inner[len(prefix) :]
        if not entry_id or "/" in entry_id:
            raise NotFound
        _method(method, ("GET", "PUT", "DELETE"))
        if method == "GET":
            entry = directory_entry_by_id(
                self.database,
                self.workspace_id,
                self.actor_id,
                kind,
                entry_id,
                scope=self.scope,
            )
            return BlockResponse(200, _jsonable(entry))
        if method == "PUT":
            data = _body(body, {"name", "email", "phone", "company_id", "revision"})
            entry = update_directory_entry(
                self.database,
                self.workspace_id,
                self.actor_id,
                kind,
                entry_id,
                _integer(data.get("revision")),
                _directory_fields(data),
                self.now(),
                scope=self.scope,
            )
            return BlockResponse(200, _jsonable(entry))
        data = _body(body, {"revision"})
        entry = archive_directory_entry(
            self.database,
            self.workspace_id,
            self.actor_id,
            kind,
            entry_id,
            _integer(data.get("revision")),
            self.now(),
            scope=self.scope,
        )
        return BlockResponse(200, _jsonable(entry))


def _method(method: str, allowed: tuple[str, ...]) -> None:
    if method not in allowed:
        raise MethodNotAllowed(allowed)


def _query_map(
    query: Mapping[str, str] | Sequence[tuple[str, str]] | None,
) -> dict[str, str]:
    if query is None:
        return {}
    if isinstance(query, Mapping):
        result: dict[str, str] = {}
        for key, value in query.items():
            if isinstance(value, (list, tuple)):
                if len(value) != 1:
                    raise WorkspaceRecordInput
                value = value[0]
            if not isinstance(value, str):
                raise WorkspaceRecordInput
            result[str(key)] = value
        return result
    result = {}
    for key, value in query:
        if key in result:
            raise WorkspaceRecordInput
        result[key] = value
    return result


def _page(
    query: dict[str, str], extra: tuple[str, ...] = ()
) -> tuple[int, Mapping[str, str]]:
    allowed = {"after", "limit", *extra}
    if any(key not in allowed for key in query):
        raise WorkspaceRecordInput
    limit = PAGE_DEFAULT
    if "limit" in query:
        try:
            limit = int(query["limit"])
        except ValueError as error:
            raise WorkspaceRecordInput from error
        if limit < 1 or limit > PAGE_MAX:
            raise WorkspaceRecordInput
    return limit, query


def _body(body: Any, allowed: set[str]) -> Mapping[str, Any]:
    if not isinstance(body, Mapping):
        raise WorkspaceRecordInput
    if any(key not in allowed for key in body):
        raise WorkspaceRecordInput
    return body


def _text(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise WorkspaceRecordInput
    return value


def _optional_text(data: Mapping[str, Any], key: str) -> str | None:
    if key not in data:
        return None
    return _text(data[key])


def _integer(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorkspaceRecordInput
    return value


def _directory_fields(data: Mapping[str, Any]) -> DirectoryFields:
    return DirectoryFields(
        name=_text(data.get("name")),
        email=_text(data.get("email")),
        phone=_text(data.get("phone")),
        company_id=_text(data.get("company_id")),
    )


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return stamp(value)
    if is_dataclass(value):
        return {key: _jsonable(item) for key, item in asdict(value).items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return value
