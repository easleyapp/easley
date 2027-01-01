"""MCP tool registration and handlers.

Each tool validates the public argument shape, reuses the core catalog,
submission and publication services, and returns structured JSON within the
configured result budget. Staged edits and advanced management use the HTTP API
or remote CLI.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from mcp import types
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from ..activity import AUTH_MCP, ActivitySink
from ..apps import catalog
from ..apps.history import HistoryService
from ..apps.inspection import Request as AppRequest
from ..apps.inspection import request_app
from ..apps.publication import PublicationService, PublishRequest
from ..apps.submissions import (
    KIND_BEGIN,
    SUBMISSION_CONTRACT_VERSION,
    BeginRequest,
    SubmissionActor,
    SubmissionError,
    SubmissionService,
    WriteRequest,
)
from ..config import Config
from ..identity.credentials import stamp
from ..identity.oauth import OAuthError, OAuthService
from ..source.validate import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES
from ..starters import _catalog
from ..store import models
from ..store.database import Database
from . import guidance
from .protocol import (
    Identity,
    app_error,
    app_origin_url,
    app_view,
    derive_request_id,
    encode_chunk,
    inline_tree_digest,
    operation_view,
    parse_instant,
    require_app_id,
    starter_inline_digest,
    tool_error,
    tool_result,
    workspace_summary,
)

if TYPE_CHECKING:
    from ..apps.hosting import Hosting

_LOG = logging.getLogger(__name__)

_API_SCOPES = ("apps:read", "apps:manage", "apps:use")
_EXCHANGE_PATH = "/api/v1/auth/exchange"


@dataclass(frozen=True, slots=True)
class Services:
    """The core services one MCP request may use."""

    config: Config
    database: Database
    oauth: OAuthService
    submission: SubmissionService
    publication: PublicationService
    history: HistoryService
    hosting: Hosting | None = None
    activity: ActivitySink | None = None


@dataclass(frozen=True, slots=True)
class _InlineFile:
    """One decoded inline file and the encoding the caller declared."""

    path: str
    content: bytes
    encoding: str
    sha256: str

    @property
    def size(self) -> int:
        return len(self.content)


@dataclass(frozen=True, slots=True)
class _InlineState:
    """Acknowledged complete files, active uploads and declarations."""

    files: dict[str, tuple[int, str]]
    uploads: dict[str, tuple[str, int, int | None]]
    declarations: dict[str, dict[str, Any]]


def _actor(identity: Identity) -> SubmissionActor:
    return SubmissionActor(
        workspace_id=identity.workspace_id,
        user_id=identity.user_id,
        can_manage=True,
        audit_source="mcp",
    )


def _limits(services: Services) -> dict[str, int]:
    return services.submission.limits.as_dict()


# ----------------------------------------------------------------------
# Tool definitions
# ----------------------------------------------------------------------


def _tool(
    name: str,
    title: str,
    description: str,
    schema: dict[str, Any],
    *,
    read_only: bool = False,
    idempotent: bool = False,
    destructive: bool = False,
    open_world: bool = False,
) -> types.Tool:
    return types.Tool(
        name=name,
        title=title,
        description=description,
        inputSchema=schema,
        annotations=types.ToolAnnotations(
            title=title,
            readOnlyHint=read_only,
            idempotentHint=idempotent,
            destructiveHint=destructive,
            openWorldHint=open_world,
        ),
    )


_STR = {"type": "string"}
_BOOL = {"type": "boolean"}
_INT = {"type": "integer"}


def tool_definitions() -> list[types.Tool]:
    """Return the six approved tools in stable discovery order."""
    starter_names = " or ".join(
        f'"{name}"' for name in _catalog.selections()
    )
    return [
        _tool(
            "create_app",
            "Create app",
            "Create an empty private app that owns its workspace name "
            "immediately. Requires durable request_id and request_created_at; "
            "reuse the same pair only to retry. No source, starter, build or "
            "runtime starts here. Submit source with deploy_app using app_id "
            f"and base_version 0. Maintained starters: {starter_names}. "
            "Workspace app quota applies. Use manage_app for start, stop or "
            "retry; visibility, Delete and other advanced management use the "
            "Easley CLI or HTTP API.",
            {
                "type": "object",
                "properties": {
                    "name": {
                        **_STR,
                        "description": (
                            "3-30 lowercase letters, digits or hyphens; unique "
                            "in your workspace"
                        ),
                    },
                    "request_id": {
                        **_STR,
                        "description": "durable retry identity for this create",
                    },
                    "request_created_at": {
                        **_STR,
                        "description": "when this create request was first created (UTC)",
                    },
                },
                "required": ["name", "request_id", "request_created_at"],
            },
            idempotent=True,
        ),
        _tool(
            "deploy_app",
            "Deploy app",
            "Publish inline source for an existing app selected by immutable "
            "app_id, as its creator or an enabled current workspace editor. "
            "Provide app_id, base_version (current source_version, 0 if empty), "
            "exactly one of files or starter, request_id and request_created_at. "
            "Source is one complete editable Docker build context with a root "
            "Dockerfile; .dockerignore is optional. Maintained starters "
            f"initialize empty apps: {starter_names}. Easley does not rewrite "
            "your Dockerfile; Procfile, app.json and CHECKS are rejected. "
            "Inline calls stage, validate and publish automatically. The call must fit "
            "limits.tool_input_bytes. Validation checks structure, not "
            "compilation or runtime behavior. Staged or incremental edits and "
            "validate-only runs use the Easley CLI or HTTP API. "
            + guidance.RUNTIME_GUIDANCE
            + " "
            + guidance.REPLAY_GUIDANCE
            + " Poll deployment_operation_id with get_app; serving requires "
            "fresh availability=\"running\" and active_version matching the "
            "accepted version. Describe hosting as Easley; keep infrastructure "
            "details out of user interfaces and app documentation.",
            {
                "type": "object",
                "properties": {
                    "app_id": {
                        **_STR,
                        "description": "immutable app ID from create_app or list_apps",
                    },
                    "files": {
                        "type": "array",
                        "description": (
                            "Complete inline build context with path, content "
                            "and encoding. Cannot combine with starter."
                        ),
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": _STR,
                                "content": _STR,
                                "encoding": {
                                    "type": "string",
                                    "enum": ["utf8", "base64"],
                                },
                            },
                            "required": ["path", "content"],
                        },
                    },
                    "starter": {
                        "type": "string",
                        "enum": _catalog.selections(),
                        "description": (
                            "Maintained starter into an empty app; cannot "
                            "combine with files."
                        ),
                    },
                    "base_version": {
                        **_INT,
                        "description": (
                            "Current source_version, 0 if empty. A stale value "
                            "conflicts."
                        ),
                    },
                    "request_id": {
                        **_STR,
                        "description": (
                            "Durable replay identity; reuse only with identical "
                            "arguments. Replay returns the original version and "
                            "deployment_operation_id."
                        ),
                    },
                    "request_created_at": {
                        **_STR,
                        "description": (
                            "Original UTC timestamp; reuse only for the same "
                            "identity."
                        ),
                    },
                },
                "required": [
                    "app_id",
                    "base_version",
                    "request_id",
                    "request_created_at",
                ],
            },
            idempotent=True,
            destructive=True,
        ),
        _tool(
            "get_app",
            "Get app",
            "Read one app by immutable app_id: lifecycle, desired state, fresh "
            "availability, control_revision, team_editing, public visibility, "
            "active/source versions and latest operation (app.operation). Pass "
            "operation_id from deploy_app or manage_app to read that exact "
            "operation with fresh app state; it includes safe stages and "
            "poll_after_ms. A completed operation does not prove current "
            "serving: fresh app.availability and app.active_version are "
            "authoritative. operation_id cannot combine with request, source "
            "or include_files. After a completed Delete, "
            "get_app(operation_id=<delete op>) returns that operation with no "
            "app object; ordinary reads on the tombstone still fail. source "
            "reads current inventory or file ranges; include_files returns "
            "current editable files when within the result budget; request "
            "sends one bounded HTTP request to the app. Source history is "
            "available through the Easley CLI or HTTP API.",
            {
                "type": "object",
                "properties": {
                    "app_id": {
                        **_STR,
                        "description": "immutable opaque app ID from create_app or list_apps",
                    },
                    "operation_id": {
                        **_INT,
                        "description": (
                            "Exact operation ID from deploy_app or manage_app; "
                            "returns it with fresh app state. Cannot combine "
                            "with request, source or include_files."
                        ),
                    },
                    "include_files": _BOOL,
                    "request": {
                        "type": "object",
                        "description": "Optional bounded HTTP request to the selected app.",
                    },
                    "source": {
                        "type": "object",
                        "description": "Optional current editable source read.",
                    },
                },
                "required": ["app_id"],
            },
        ),
        _tool(
            "issue_api_access",
            "Issue API access",
            "Issue a single-use handoff_code valid for up to 60 seconds. Send it "
            "to exchange_url in a JSON body or to easley-cli login --handoff-stdin "
            "for an API bearer valid for up to 15 minutes. "
            'scopes defaults to ["apps:read"]; choose any of "apps:read", '
            '"apps:manage" and "apps:use". '
            "The handoff code is not a bearer token, works once, and must be "
            "kept secret; do not put it in URLs, command-line arguments or logs. "
            "API credentials cannot access MCP, browser or block records.",
            {
                "type": "object",
                "properties": {
                    "scopes": {
                        "type": "array",
                        "uniqueItems": True,
                        "items": {
                            "type": "string",
                            "enum": list(_API_SCOPES),
                        },
                        "description": (
                            "API scopes to grant; defaults to [\"apps:read\"]. "
                            "apps:manage includes read; apps:use authorizes app "
                            "requests."
                        ),
                    },
                },
            },
        ),
        _tool(
            "list_apps",
            "List apps",
            "List apps in your workspace. Every result carries the immutable "
            "app_id, name, URL, source_version (0 until source is published), "
            "lifecycle status, fresh availability, visibility and latest "
            "operation. Fresh availability=\"running\" with active_version "
            "matching the deployed version verifies serving. public=true opens "
            "by link without signing in; apps start private and visibility "
            "changes use the Easley CLI or HTTP API. Use next_cursor with "
            "cursor to page. workspace reports the Free plan and app_quota "
            "limit, used and remaining for the whole workspace, not just this "
            "page.",
            {
                "type": "object",
                "properties": {
                    "cursor": {
                        **_STR,
                        "description": "opaque next_cursor from a previous list_apps page",
                    },
                    "limit": {
                        **_INT,
                        "description": (
                            "requested page size; Easley clamps it to its bound"
                        ),
                    },
                },
            },
            read_only=True,
            idempotent=True,
        ),
        _tool(
            "manage_app",
            "Manage app",
            "Manage one existing app selected by immutable app_id. "
            "action=start resumes serving accepted source, stop preserves "
            "source, data and configuration without serving, and retry "
            "rebuilds accepted source without a new revision. start and stop "
            "and retry are creator-only. All require request_id and "
            "request_created_at; start and stop also require the current "
            "control_revision from get_app. Reuse request identity only to "
            "retry the same action. Poll get_app(app_id, "
            "operation_id=<the returned operation.id>) for that exact accepted "
            "operation; app.operation is only the latest. A stopped app "
            "accepts source-only publication and stays stopped until Start. "
            "Delete, visibility, team editing and restore use the Easley CLI "
            "or HTTP API.",
            {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["start", "stop", "retry"],
                        "description": (
                            "start serves accepted source; stop preserves "
                            "source, data and configuration without serving; "
                            "retry rebuilds accepted source without a new "
                            "revision."
                        ),
                    },
                    "app_id": {
                        **_STR,
                        "description": "immutable opaque app ID from create_app or list_apps",
                    },
                    "control_revision": {
                        **_INT,
                        "description": "Current control_revision for start or stop.",
                    },
                    "request_id": {
                        **_STR,
                        "description": "Durable replay identity for this action.",
                    },
                    "request_created_at": {
                        **_STR,
                        "description": "Original UTC timestamp for this action.",
                    },
                },
                "required": ["action", "app_id"],
            },
        ),
    ]


# ----------------------------------------------------------------------
# Handlers
# ----------------------------------------------------------------------


def _identity_from(server) -> Identity | None:
    context = server.request_context
    request = context.request
    if request is None:
        return None
    return getattr(request.state, "mcp_identity", None)


def register_tools(server, services: Services) -> None:
    """Register tools and versioned block resources on ``server``."""
    definitions = tool_definitions()

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return definitions

    @server.call_tool()
    async def call_tool(
        name: str, arguments: dict[str, Any]
    ) -> types.CallToolResult:
        identity = _identity_from(server)
        if identity is None:
            return tool_error("missing workspace identity")
        handler = _HANDLERS.get(name)
        if handler is None:
            return tool_error("Unknown tool.")
        try:
            return await run_in_threadpool(
                handler, services, identity, arguments or {}
            )
        except (catalog.CatalogError, SubmissionError) as exc:
            return app_error(exc)
        except OAuthError as exc:
            return tool_error(str(exc))
        except ValueError as exc:
            return tool_error(str(exc))
        except Exception as exc:  # noqa: BLE001 - boundary stays safe
            _LOG.exception("MCP tool %s failed", name, exc_info=exc)
            return tool_error(
                "Easley could not complete this request. Try again, or contact "
                "your workspace operator if it continues."
            )

    _register_block_resources(server)


def _list_apps(
    services: Services, identity: Identity, arguments: dict[str, Any]
) -> types.CallToolResult:
    actor = identity.actor()
    cursor = str(arguments.get("cursor") or "")
    limit = int(arguments.get("limit") or 0)
    if limit == 0:
        limit = 50
    if not 1 <= limit <= 100:
        raise ValueError("Choose a page size from 1 to 100.")
    after = ""
    if cursor:
        if len(cursor) > 256:
            raise ValueError("That app cursor is invalid.")
        try:
            padded = cursor + "=" * (-len(cursor) % 4)
            after = base64.urlsafe_b64decode(padded.encode("ascii")).decode("ascii")
        except (ValueError, binascii.Error, UnicodeDecodeError):
            raise ValueError("That app cursor is invalid.") from None
        if not _valid_app_id(after):
            raise ValueError("That app cursor is invalid.")
    with services.database.read() as session:
        rows = session.scalars(
            select(models.App.id)
            .where(
                models.App.workspace_id == actor.workspace_id,
                models.App.deleted_at.is_(None),
                models.App.id > after,
            )
            .order_by(models.App.id.asc())
            .limit(limit + 1)
        ).all()
    more = len(rows) > limit
    shown = list(rows[:limit])
    views: list[dict[str, Any]] = []
    for app_id in shown:
        try:
            app = catalog.get_app(services.database, actor, app_id)
        except catalog.AppNotFound:
            continue
        views.append(app_view(services.database, services.config, actor, app))
    output: dict[str, Any] = {
        "apps": views,
        "workspace": workspace_summary(
            services.database, actor, services.config.workspace_app_limit
        ),
        "transfer_capabilities": {
            "contract_version": SUBMISSION_CONTRACT_VERSION,
            "keyed_writes": True,
            "staged_edits": False,
            "resume_inspection": False,
            "limits": _limits(services),
        },
    }
    if more and shown:
        output["next_cursor"] = (
            base64.urlsafe_b64encode(shown[-1].encode("ascii"))
            .rstrip(b"=")
            .decode("ascii")
        )
    return tool_result(services.config, output)


def _valid_app_id(value: str) -> bool:
    if len(value) != 36 or not value.startswith("app_"):
        return False
    try:
        int(value[4:], 16)
    except ValueError:
        return False
    return value == value.lower()


def _get_app(
    services: Services, identity: Identity, arguments: dict[str, Any]
) -> types.CallToolResult:
    actor = identity.actor()
    app_id = require_app_id(str(arguments.get("app_id") or ""))
    operation_id = _optional_int(arguments, "operation_id")
    include_files = bool(arguments.get("include_files"))
    request = arguments.get("request")
    source = arguments.get("source")

    if (
        arguments.get("include_history")
        or arguments.get("before_version") is not None
        or arguments.get("limit") is not None
    ):
        return tool_error(
            "Source history is available through the Easley CLI or HTTP API: "
            "GET /api/v1/apps/{app_id}/history."
        )
    if include_files and (request is not None or source is not None):
        return tool_error(
            "include_files cannot be combined with request or source; choose one."
        )
    if request is not None and source is not None:
        return tool_error("request cannot be combined with source; choose one.")
    if operation_id is not None:
        if operation_id <= 0:
            return tool_error(
                "operation_id must be the positive id returned by deploy_app or "
                "manage_app."
            )
        if include_files or request is not None or source is not None:
            return tool_error(
                "operation_id cannot be combined with request, source or "
                "include_files; choose one."
            )
        operation = _load_operation(services, identity, app_id, operation_id)
        output: dict[str, Any] = {"operation": operation_view(operation)}
        try:
            app = catalog.get_app(services.database, actor, app_id)
        except catalog.AppNotFound:
            if not (
                operation.kind == "delete" and operation.state == "completed"
            ):
                raise
        else:
            output["app"] = app_view(
                services.database, services.config, actor, app
            )
        return tool_result(services.config, output)

    app = catalog.get_app(services.database, actor, app_id)
    output = {
        "app": app_view(services.database, services.config, actor, app)
    }
    if source is not None:
        return _source_read(services, actor, app_id, source, output)
    if include_files:
        return _editable_files(services, actor, app, output)
    if request is not None:
        response = request_app(
            services.database,
            actor,
            app_id,
            AppRequest(
                method=str(request.get("method") or ""),
                path=str(request.get("path") or "/"),
                headers=request.get("headers"),
                body=str(request.get("body") or ""),
                encoding=str(request.get("encoding") or ""),
            ),
            public_url=app_origin_url(services.config, app.origin),
            activity=services.activity,
            activity_auth=AUTH_MCP,
        )
        output["response"] = _bounded_response(
            services.config, output, response.to_dict()
        )
        return tool_result(services.config, output)
    return tool_result(services.config, output)


def _source_read(
    services: Services,
    actor: catalog.Actor,
    app_id: str,
    source: dict[str, Any],
    output: dict[str, Any],
) -> types.CallToolResult:
    kind = str(source.get("kind") or "")
    version = _optional_int(source, "version") or 0
    if kind == "inventory":
        view = services.history.current_editable(actor, app_id)
        _check_source_version(view.version, version)
        output["source"] = _inventory_page(
            services, view, str(source.get("cursor") or ""),
            _optional_int(source, "limit") or 0,
        )
        return tool_result(services.config, output)
    if kind == "file":
        path = str(source.get("path") or "")
        if not path:
            return tool_error("A source file read requires path.")
        if version <= 0:
            return tool_error(
                "A source file read requires the current version from get_app or "
                "a source inventory read."
            )
        view = services.history.current_editable(actor, app_id)
        _check_source_version(view.version, version)
        found = next(
            (item.content for item in view.files if item.path == path), None
        )
        if found is None:
            raise SubmissionError(
                "file_not_found",
                "That file was not found in the current source.",
            )
        output["file"] = _read_range(
            services,
            found,
            offset=_optional_int(source, "offset") or 0,
            max_bytes=_optional_int(source, "max_bytes") or 0,
            encoding=str(source.get("encoding") or ""),
            stored_sha256=str(source.get("stored_sha256") or ""),
        )
        return tool_result(services.config, output)
    return tool_error("source.kind must be inventory or file.")


def _check_source_version(current: int, requested: int) -> None:
    if requested and requested != current:
        raise SubmissionError(
            "source_changed",
            "The app source changed; read the current version.",
        )


def _inventory_page(
    services: Services,
    view,
    cursor: str,
    limit: int,
) -> dict[str, Any]:
    entries = [
        {
            "path": item.path,
            "size": len(item.content),
            "sha256": hashlib.sha256(item.content).hexdigest(),
        }
        for item in view.files
    ]
    page_limit = limit or services.config.source_submission.metadata_items
    page_limit = max(1, min(page_limit, services.config.source_submission.metadata_items))
    start = 0
    if cursor:
        try:
            start = int(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
        except (ValueError, binascii.Error):
            raise ValueError("That source cursor is invalid.") from None
        if start < 0 or start > len(entries):
            raise ValueError("That source cursor is invalid.")
    shown = entries[start : start + page_limit]
    more = start + len(shown) < len(entries)
    output: dict[str, Any] = {
        "contract_version": SUBMISSION_CONTRACT_VERSION,
        "app_id": view.app_id,
        "version": view.version,
        "editable_digest": view.digest,
        "files": shown,
        "complete": not more,
        "items_total": len(entries),
    }
    if more:
        output["next_cursor"] = (
            base64.urlsafe_b64encode(str(start + len(shown)).encode("ascii"))
            .rstrip(b"=")
            .decode("ascii")
        )
        output["limit_hit"] = True
    return output


def _editable_files(
    services: Services,
    actor: catalog.Actor,
    app: catalog.App,
    output: dict[str, Any],
) -> types.CallToolResult:
    view = services.history.current_editable(actor, app.id)
    read_bytes = services.config.source_submission.read_bytes
    total = sum(len(item.content) for item in view.files)
    oversized = any(len(item.content) > read_bytes for item in view.files)
    if oversized or total > services.config.source_submission.tool_result_bytes // 2:
        output["files_complete"] = False
        output["hint"] = guidance.LARGE_FILES_HINT
        return tool_result(services.config, output)
    files = []
    for item in view.files:
        text, encoding = encode_chunk(item.content)
        files.append({"path": item.path, "content": text, "encoding": encoding})
    output["files"] = files
    output["files_complete"] = True
    if not _output_fits(services.config, output):
        output.pop("files", None)
        output["files_complete"] = False
        output["hint"] = guidance.LARGE_FILES_HINT
    return tool_result(services.config, output)


def _output_fits(config: Config, output: dict[str, Any]) -> bool:
    encoded = json.dumps(output, ensure_ascii=False, separators=(",", ":"))
    return (
        len(encoded.encode("utf-8")) * 2 + 256
        <= config.source_submission.tool_result_bytes
    )


def _bounded_response(
    config: Config, output: dict[str, Any], response: dict[str, Any]
) -> dict[str, Any]:
    candidate = dict(output)
    candidate["response"] = response
    if _output_fits(config, candidate):
        return response
    encoded = str(response.get("body") or "")
    if not encoded:
        raise ValueError(
            "The app request completed and was sent once, but its result exceeds "
            "the MCP response budget. Use issue_api_access and the HTTP API or "
            "the Easley CLI to request the app directly; do not retry a write. "
            "[result_budget_exceeded]"
        )
    is_base64 = str(response.get("encoding") or "") == "base64"
    try:
        data = base64.b64decode(encoded, validate=True) if is_base64 else encoded.encode("utf-8")
    except (binascii.Error, UnicodeEncodeError):
        raise ValueError(
            "The app request completed but its response could not be bounded. "
            "Do not retry a write."
        ) from None
    best = -1
    low, high = 0, len(data)
    while low <= high:
        middle = (low + high) // 2
        trial = dict(response)
        trial["body"] = (
            base64.b64encode(data[:middle]).decode("ascii")
            if is_base64
            else data[:middle].decode("utf-8", "ignore")
        )
        trial["truncated"] = True
        probe = dict(output)
        probe["response"] = trial
        if _output_fits(config, probe):
            best = middle
            low = middle + 1
        else:
            high = middle - 1
    if best <= 0:
        raise ValueError(
            "The app request completed and was sent once, but its result exceeds "
            "the MCP response budget. Use issue_api_access and the HTTP API or "
            "the Easley CLI to request the app directly; do not retry a write. "
            "[result_budget_exceeded]"
        )
    bounded = dict(response)
    if is_base64:
        bounded["body"] = base64.b64encode(data[:best]).decode("ascii")
    else:
        end = best
        while 0 < end < len(data) and (data[end] & 0xC0) == 0x80:
            end -= 1
        bounded["body"] = data[:end].decode("utf-8", "ignore")
    bounded["truncated"] = True
    return bounded


def _load_operation(
    services: Services, identity: Identity, app_id: str, operation_id: int
) -> models.AppOperation:
    with services.database.read() as session:
        operation = session.get(models.AppOperation, operation_id)
        if (
            operation is None
            or operation.app_id != app_id
            or operation.workspace_id != identity.workspace_id
        ):
            raise catalog.AppNotFound("That app was not found.")
        return operation


def _create_app(
    services: Services, identity: Identity, arguments: dict[str, Any]
) -> types.CallToolResult:
    name = str(arguments.get("name") or "")
    request_id = str(arguments.get("request_id") or "")
    created_at = _timestamp_text(arguments)
    if not catalog.valid_name(name):
        return tool_error("Use 3-30 lowercase letters, digits or hyphens.")
    if not request_id:
        return tool_error("create_app requires request_id and request_created_at.")
    result = catalog.create_app(
        services.database,
        identity.actor(),
        name,
        request_id,
        created_at,
        request_window=services.config.source_submission.request_window,
        default_app_limit=services.config.workspace_app_limit,
    )
    view = app_view(
        services.database, services.config, identity.actor(), result.app
    )
    output: dict[str, Any] = {
        "app": view,
        "server_time": stamp(datetime.now(UTC)),
        "contract_version": SUBMISSION_CONTRACT_VERSION,
        "limits": _limits(services),
        "instructions": guidance.CREATE_INSTRUCTIONS,
    }
    return tool_result(services.config, output)


def _deploy_app(
    services: Services, identity: Identity, arguments: dict[str, Any]
) -> types.CallToolResult:
    if (
        arguments.get("submission_id")
        or arguments.get("submission_revision") is not None
        or arguments.get("validate_only")
    ):
        return tool_error(
            "Staged submissions and validate-only runs use the Easley CLI or "
            "HTTP API. deploy_app accepts inline files or a maintained starter."
        )
    app_id = str(arguments.get("app_id") or "")
    if not app_id:
        return tool_error(
            "deploy_app requires app_id. Create an app with create_app first; a "
            "typo never creates one."
        )
    app_id = require_app_id(app_id)
    base_version = _optional_int(arguments, "base_version")
    if base_version is None:
        return tool_error(
            "deploy_app requires base_version from get_app (0 for an app with no "
            "source)."
        )
    if base_version < 0:
        return tool_error("base_version must be nonnegative.")
    request_id = str(arguments.get("request_id") or "")
    if not request_id or not arguments.get("request_created_at"):
        return tool_error(
            "deploy_app requires request_id and request_created_at; there is no "
            "unkeyed writer."
        )
    files = arguments.get("files")
    starter = str(arguments.get("starter") or "")
    if (not files) == (not starter):
        return tool_error("deploy_app requires exactly one of files or starter.")
    if starter and base_version != 0:
        return tool_error(
            "The starter requires base_version 0; it only initializes an app "
            "with no source."
        )
    if starter and not _catalog.supported(starter):
        return tool_error(
            "The supported starters are "
            + ", ".join(_catalog.selections())
            + "."
        )

    actor = _actor(identity)
    serialized = len(
        json.dumps(arguments, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
    )
    if (
        serialized > services.config.source_submission.tool_input_bytes
        and not _has_request(services, actor, request_id)
    ):
        raise ValueError(
            "This inline call's serialized input exceeds the configured input "
            "size. Each deploy_app call requires the complete project. Use the "
            "Easley CLI or HTTP API to upload larger projects."
        )

    payload = _inline_payload(starter, files)
    digest = (
        starter_inline_digest(starter)
        if starter
        else inline_tree_digest([(item.path, item.content) for item in payload])
    )
    created_text = _timestamp_text(arguments)

    begin = services.submission.begin(
        actor,
        BeginRequest(
            app_id=app_id,
            base_version=base_version,
            request_id=request_id,
            request_created_at=created_text,
            mode="full",
            kind=KIND_BEGIN,
            inline_digest=digest,
        ),
    )
    revision = begin.revision
    if begin.state == "published":
        if not starter:
            _verify_terminal_replay(
                services, actor, begin.operation_id, payload
            )
    else:
        revision = _stage_inline(
            services,
            actor,
            begin.operation_id,
            revision,
            payload,
            request_id,
        )

    publication = services.publication.publish(
        actor,
        PublishRequest(
            operation_id=begin.operation_id,
            expected_revision=revision,
            request_id=derive_request_id(request_id, "publish"),
        ),
    )
    output = _publication_output(publication)
    _fill_published_app(services, identity, app_id, output)
    return tool_result(services.config, output)


def _publication_output(result) -> dict[str, Any]:
    output: dict[str, Any] = {
        "contract_version": result.contract_version,
        "submission_id": result.operation_id,
        "app_id": result.app_id,
        "version": result.version,
        "replayed": result.replayed,
        "source_outcome": result.source_outcome,
        "deployment_requested": result.deployment_requested,
        "evidence": result.evidence.as_dict(),
    }
    if result.deployment_operation_id:
        output["deployment_operation_id"] = result.deployment_operation_id
    return output


def _fill_published_app(
    services: Services, identity: Identity, app_id: str, output: dict[str, Any]
) -> None:
    try:
        view = catalog.get_app(services.database, identity.actor(), app_id)
    except catalog.AppNotFound:
        return
    app_dict = app_view(
        services.database, services.config, identity.actor(), view
    )
    output["app"] = app_dict
    output["status"] = str(app_dict.get("status", ""))
    output["url"] = str(app_dict.get("url", ""))


def _has_request(
    services: Services, actor: SubmissionActor, request_id: str
) -> bool:
    try:
        services.submission.find_by_request(actor, KIND_BEGIN, request_id)
    except SubmissionError:
        return False
    return True


def _decode_inline(path: str, content: str, encoding: str) -> bytes:
    if not path:
        raise ValueError("A file is missing its path.")
    if encoding == "utf8":
        return content.encode("utf-8")
    if encoding == "base64":
        try:
            return base64.b64decode(
                content.replace("\r", "").replace("\n", ""), validate=True
            )
        except (binascii.Error, ValueError):
            raise ValueError(f"Invalid base64 content: {path}.") from None
    raise ValueError(f"Invalid encoding for {path}: use utf8 or base64.")


def _inline_payload(starter: str, files: Any) -> list[_InlineFile]:
    """Decode the complete inline tree in canonical path order."""
    payload: list[_InlineFile] = []
    if starter:
        for path, content in sorted(_catalog.files_for(starter).items()):
            encoding = "utf8"
            try:
                content.decode("utf-8")
            except UnicodeDecodeError:
                encoding = "base64"
            payload.append(_inline_file(path, content, encoding))
    else:
        seen: set[str] = set()
        for item in files or []:
            if not isinstance(item, dict):
                raise ValueError(  # noqa: TRY004
                    "Each file needs path, content and encoding."
                )
            path = str(item.get("path") or "")
            encoding = str(item.get("encoding") or "utf8")
            content = _decode_inline(
                path, str(item.get("content") or ""), encoding
            )
            if path in seen:
                raise ValueError("A submission repeats the same file path.")
            seen.add(path)
            payload.append(_inline_file(path, content, encoding))
    payload.sort(key=lambda item: item.path)
    if len(payload) > MAX_FILES:
        raise ValueError(
            f"The source exceeds the maximum of {MAX_FILES} files."
        )
    total = 0
    for item in payload:
        if item.size > MAX_FILE_BYTES:
            raise ValueError(
                f"A file exceeds the maximum size of {MAX_FILE_BYTES} bytes."
            )
        total += item.size
        if total > MAX_TOTAL_BYTES:
            raise ValueError(
                f"The source exceeds the maximum total size of "
                f"{MAX_TOTAL_BYTES} bytes."
            )
    return payload


def _inline_file(path: str, content: bytes, encoding: str) -> _InlineFile:
    return _InlineFile(
        path=path,
        content=content,
        encoding=encoding,
        sha256=hashlib.sha256(content).hexdigest(),
    )


def _inline_state(
    services: Services, actor: SubmissionActor, operation_id: str
) -> _InlineState | None:
    """Read the acknowledged inline progress, or None when metadata expired."""
    files = _inspect_items(services, actor, operation_id, "files")
    if files is None:
        return None
    uploads = _inspect_items(services, actor, operation_id, "uploads")
    declarations = _inspect_items(
        services, actor, operation_id, "declarations"
    )
    if uploads is None or declarations is None:
        return None
    return _InlineState(
        files={
            str(item["path"]): (int(item["size"]), str(item["sha256"]))
            for item in files
            if isinstance(item, dict)
        },
        uploads={
            str(item["path"]): (
                str(item["upload_id"]),
                int(item["offset"]),
                None
                if item.get("expected_size") is None
                else int(item["expected_size"]),
            )
            for item in uploads
            if isinstance(item, dict)
        },
        declarations={
            str(item["path"]): item
            for item in declarations
            if isinstance(item, dict)
        },
    )


def _inspect_items(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    section: str,
) -> list[dict[str, Any]] | None:
    limit = services.config.source_submission.metadata_items
    first = services.submission.inspect(
        actor, operation_id, section=section, limit=limit
    )
    if first.get("metadata_unavailable"):
        return None
    items: list[dict[str, Any]] = [
        item for item in first.get(section, []) if isinstance(item, dict)
    ]
    cursor = str(first.get("next_cursor") or "")
    seen: set[str] = set()
    while cursor:
        if cursor in seen or len(seen) > MAX_FILES + 16:
            raise SubmissionError(
                "staging_unavailable",
                "Easley could not read this submission's progress. Try again "
                "shortly.",
                retryable=True,
            )
        seen.add(cursor)
        page = services.submission.inspect(
            actor, operation_id, section=section, cursor=cursor, limit=limit
        )
        if page.get("metadata_unavailable"):
            return None
        items.extend(
            item for item in page.get(section, []) if isinstance(item, dict)
        )
        cursor = str(page.get("next_cursor") or "")
    return items


def _inline_request_changed() -> SubmissionError:
    return SubmissionError(
        "request_id_reused",
        "That request ID was already used with different input. Use a new "
        "request ID.",
    )


def _verified_inline_state(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    state: _InlineState,
    payload: list[_InlineFile],
) -> _InlineState:
    """Verify acknowledged progress, refreshing once if an upload finished."""
    try:
        return _verify_inline_progress(
            services, actor, operation_id, state, payload
        )
    except SubmissionError as exc:
        if exc.code != "upload_not_found":
            raise
        refreshed = _inline_state(services, actor, operation_id)
        if refreshed is None:
            raise
        return _verify_inline_progress(
            services, actor, operation_id, refreshed, payload
        )


def _verify_inline_progress(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    state: _InlineState,
    payload: list[_InlineFile],
) -> _InlineState:
    supplied = {item.path: item for item in payload}
    for path, (size, sha) in state.files.items():
        item = supplied.get(path)
        if item is None or item.size != size or item.sha256 != sha:
            raise _inline_request_changed()
    uploads: dict[str, tuple[str, int, int | None]] = {}
    for path, (upload_id, offset, expected_size) in state.uploads.items():
        item = supplied.get(path)
        if item is None:
            raise _inline_request_changed()
        if expected_size is not None and expected_size != item.size:
            raise _inline_request_changed()
        evidence = services.submission.read_upload_prefix(
            actor, operation_id, upload_id, path=path
        )
        if evidence.expected_size is not None and evidence.expected_size != item.size:
            raise _inline_request_changed()
        if evidence.offset > item.size:
            raise SubmissionError(
                "staged_source_unavailable",
                "Easley detected corrupted staged source and cannot use it. "
                "Cancel this upload and submit those bytes again.",
            )
        expected_prefix = hashlib.sha256(
            item.content[: evidence.offset]
        ).hexdigest()
        if expected_prefix != evidence.sha256:
            raise _inline_request_changed()
        uploads[path] = (upload_id, evidence.offset, evidence.expected_size)
        if evidence.offset < offset:
            raise SubmissionError(
                "staged_source_unavailable",
                "Easley detected corrupted staged source and cannot use it. "
                "Cancel this upload and submit those bytes again.",
            )
    for path in state.declarations:
        if path not in supplied:
            raise _inline_request_changed()
    return _InlineState(
        files=state.files,
        uploads=uploads,
        declarations=state.declarations,
    )


def _verify_terminal_replay(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    payload: list[_InlineFile],
) -> None:
    state = _inline_state(services, actor, operation_id)
    if state is None:
        return
    if state.uploads or state.declarations:
        raise _inline_request_changed()
    if len(state.files) != len(payload):
        raise _inline_request_changed()
    for item in payload:
        recorded = state.files.get(item.path)
        if recorded != (item.size, item.sha256):
            raise _inline_request_changed()


def _verify_inline_complete(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    payload: list[_InlineFile],
) -> None:
    state = _inline_state(services, actor, operation_id)
    if state is None:
        raise SubmissionError(
            "staging_unavailable",
            "Easley could not confirm this upload. Inspect the submission "
            "before retrying.",
            retryable=True,
        )
    if state.uploads or state.declarations or len(state.files) != len(payload):
        raise SubmissionError(
            "file_hash_mismatch",
            "The completed file does not match the submitted content.",
        )
    for item in payload:
        if state.files.get(item.path) != (item.size, item.sha256):
            raise SubmissionError(
                "file_hash_mismatch",
                "The completed file does not match the submitted content.",
            )


def _stage_inline(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    revision: int,
    payload: list[_InlineFile],
    request_id: str,
) -> int:
    """Resume acknowledged work, then stage the remaining inline files."""
    state = _inline_state(services, actor, operation_id)
    if state is None:
        raise SubmissionError(
            "staging_unavailable",
            "Easley cannot read this submission's staged progress. Start a new "
            "request.",
            retryable=True,
        )
    state = _verified_inline_state(
        services, actor, operation_id, state, payload
    )

    limits = services.config.source_submission
    budget = max(limits.transfer_bytes, 4)
    input_budget = max(limits.tool_input_bytes, 1024)
    metadata_items = max(limits.metadata_items, 1)
    batch: list[dict[str, Any]] = []
    batch_bytes = 0

    def flush() -> None:
        nonlocal revision, batch, batch_bytes
        if not batch:
            return
        result = services.submission.write(
            actor,
            WriteRequest(
                operation_id=operation_id,
                expected_revision=revision,
                request_id=derive_request_id(
                    request_id, "write" + str(revision)
                ),
                changes=list(batch),
            ),
        )
        revision = result.revision
        batch = []
        batch_bytes = 0

    for item in payload:
        if item.path in state.files:
            continue
        if item.path in state.uploads:
            flush()
            revision = _stage_upload(
                services,
                actor,
                operation_id,
                revision,
                item,
                request_id,
                upload=state.uploads[item.path],
            )
            continue
        if item.size > budget:
            flush()
            revision = _stage_upload(
                services,
                actor,
                operation_id,
                revision,
                item,
                request_id,
            )
            continue
        change = _put_change(item)
        if batch and (
            batch_bytes + item.size > budget
            or len(batch) + 1 > metadata_items
            or _changes_size(batch + [change]) > input_budget - 2048
        ):
            flush()
        if not batch and not _wire_fits(
            operation_id, revision, request_id, [change], input_budget
        ):
            revision = _stage_upload(
                services,
                actor,
                operation_id,
                revision,
                item,
                request_id,
            )
            continue
        batch.append(change)
        batch_bytes += item.size
    flush()
    _verify_inline_complete(services, actor, operation_id, payload)
    return revision


def _put_change(item: _InlineFile) -> dict[str, Any]:
    content = (
        base64.b64encode(item.content).decode("ascii")
        if item.encoding == "base64"
        else item.content.decode("utf-8")
    )
    return {
        "type": "put_file",
        "path": item.path,
        "content": content,
        "encoding": item.encoding,
    }


def _changes_size(changes: list[dict[str, Any]]) -> int:
    return len(
        json.dumps(changes, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
    )


def _wire_fits(
    operation_id: str,
    revision: int,
    request_id: str,
    changes: list[dict[str, Any]],
    input_budget: int,
) -> bool:
    envelope = {
        "submission_id": operation_id,
        "submission_revision": revision,
        "request_id": request_id,
        "changes": changes,
    }
    encoded = json.dumps(
        envelope, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return len(encoded) <= input_budget


def _stage_upload(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    revision: int,
    item: _InlineFile,
    request_id: str,
    *,
    upload: tuple[str, int, int | None] | None = None,
) -> int:
    """Open or resume one chunked file and write the remaining bytes."""
    limits = services.config.source_submission
    budget = max(limits.transfer_bytes, 4)
    input_budget = max(limits.tool_input_bytes, 1024)
    if upload is None:
        opened = services.submission.write(
            actor,
            WriteRequest(
                operation_id=operation_id,
                expected_revision=revision,
                request_id=derive_request_id(
                    request_id,
                    "open-"
                    + hashlib.sha256(item.path.encode("utf-8")).hexdigest()[:16],
                ),
                changes=[
                    {
                        "type": "open_file",
                        "path": item.path,
                        "expected_size": item.size,
                    }
                ],
            ),
        )
        revision = opened.revision
        upload_id = ""
        for result in opened.results:
            if result.upload_id:
                upload_id = result.upload_id
        if not upload_id:
            raise SubmissionError(
                "staging_unavailable",
                "Easley could not start that file upload. Inspect the "
                "submission before retrying.",
                retryable=True,
            )
        offset = 0
    else:
        upload_id, offset, _ = upload
        if offset > item.size:
            raise SubmissionError(
                "staged_source_unavailable",
                "Easley detected corrupted staged source and cannot use it. "
                "Cancel this upload and submit those bytes again.",
            )
    if offset == item.size:
        return _complete_upload(
            services,
            actor,
            operation_id,
            revision,
            item,
            request_id,
            upload_id,
            offset,
        )
    while offset < item.size:
        chunk = _chunk_for(
            item,
            offset,
            operation_id,
            revision,
            request_id,
            upload_id,
            budget,
            input_budget,
        )
        change = {
            "type": "write_chunk",
            "upload_id": upload_id,
            "content": (
                base64.b64encode(chunk).decode("ascii")
                if item.encoding == "base64"
                else chunk.decode("utf-8")
            ),
            "encoding": item.encoding,
            "offset": offset,
            "complete": offset + len(chunk) == item.size,
        }
        written = services.submission.write(
            actor,
            WriteRequest(
                operation_id=operation_id,
                expected_revision=revision,
                request_id=derive_request_id(
                    request_id, _chunk_suffix(upload_id, offset, chunk)
                ),
                changes=[change],
            ),
        )
        revision = written.revision
        result = next(
            (
                result
                for result in written.results
                if result.upload_id == upload_id
            ),
            None,
        )
        if result is not None:
            if result.complete:
                return revision
            if result.next_offset <= offset:
                break
            offset = result.next_offset
        else:
            offset = _upload_offset(
                services, actor, operation_id, item.path, upload_id
            )
            if offset is None:
                return revision
    if offset >= item.size:
        return _complete_upload(
            services,
            actor,
            operation_id,
            revision,
            item,
            request_id,
            upload_id,
            offset,
        )
    raise SubmissionError(
        "staging_unavailable",
        "Easley could not confirm this upload progress. Inspect the "
        "submission before retrying.",
        retryable=True,
    )


def _chunk_suffix(upload_id: str, offset: int, chunk: bytes) -> str:
    upload_tag = hashlib.sha256(upload_id.encode("utf-8")).hexdigest()[:8]
    chunk_tag = hashlib.sha256(chunk).hexdigest()[:8]
    return f"chunk-{upload_tag}-{offset}-{chunk_tag}"


def _chunk_for(
    item: _InlineFile,
    offset: int,
    operation_id: str,
    revision: int,
    request_id: str,
    upload_id: str,
    transfer: int,
    input_budget: int,
) -> bytes:
    remaining = item.size - offset
    size = min(remaining, max(transfer, 4))
    if item.encoding == "utf8":
        while (
            size > 0
            and offset + size < item.size
            and (item.content[offset + size] & 0xC0) == 0x80
        ):
            size -= 1
        if size == 0:
            size = 1
    while size > 0:
        chunk = item.content[offset : offset + size]
        change = {
            "type": "write_chunk",
            "upload_id": upload_id,
            "content": (
                base64.b64encode(chunk).decode("ascii")
                if item.encoding == "base64"
                else chunk.decode("utf-8")
            ),
            "encoding": item.encoding,
            "offset": offset,
            "complete": offset + size == item.size,
        }
        if _wire_fits(
            operation_id,
            revision,
            derive_request_id(
                request_id, _chunk_suffix(upload_id, offset, chunk)
            ),
            [change],
            input_budget,
        ):
            return chunk
        size //= 2
        if item.encoding == "utf8":
            while (
                size > 0
                and offset + size < item.size
                and (item.content[offset + size] & 0xC0) == 0x80
            ):
                size -= 1
    raise ValueError(
        "The configured input budget is too small to transfer that file; "
        "increase SOURCE_TOOL_INPUT_BYTES or submit it through a staged upload."
    )


def _complete_upload(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    revision: int,
    item: _InlineFile,
    request_id: str,
    upload_id: str,
    offset: int,
) -> int:
    """Close an upload whose acknowledged offset already equals its size."""
    written = services.submission.write(
        actor,
        WriteRequest(
            operation_id=operation_id,
            expected_revision=revision,
            request_id=derive_request_id(
                request_id, _chunk_suffix(upload_id, offset, b"")
            ),
            changes=[
                {
                    "type": "write_chunk",
                    "upload_id": upload_id,
                    "content": "",
                    "encoding": item.encoding,
                    "offset": offset,
                    "complete": True,
                }
            ],
        ),
    )
    return written.revision


def _upload_offset(
    services: Services,
    actor: SubmissionActor,
    operation_id: str,
    path: str,
    upload_id: str,
) -> int | None:
    uploads = _inspect_items(services, actor, operation_id, "uploads")
    if uploads is None:
        return None
    for item in uploads:
        if (
            str(item.get("path") or "") == path
            and str(item.get("upload_id") or "") == upload_id
        ):
            return int(item.get("offset") or 0)
    return None


def _timestamp_text(arguments: dict[str, Any]) -> str:
    """Return the client's original RFC 3339 timestamp without narrowing it."""
    value = arguments.get("request_created_at")
    if isinstance(value, datetime):
        return stamp(value)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("request_created_at is required.")
    text = value.strip()
    parse_instant(text, field="request_created_at")
    return text


def _manage_app(
    services: Services, identity: Identity, arguments: dict[str, Any]
) -> types.CallToolResult:
    action = str(arguments.get("action") or "")
    app_id = require_app_id(str(arguments.get("app_id") or ""))
    actor = identity.actor()
    output: dict[str, Any] = {
        "action": action,
        "app_id": app_id,
        "server_time": stamp(datetime.now(UTC)),
    }
    control_revision = _optional_int(arguments, "control_revision")
    request_id = str(arguments.get("request_id") or "")
    created_at = arguments.get("request_created_at")

    if action in ("start", "stop"):
        _reject_fields(arguments, {"control_revision", "request_id", "request_created_at"})
        if control_revision is None:
            return tool_error(
                f"{action} requires control_revision from get_app."
            )
        if not request_id or not created_at:
            return tool_error(
                f"{action} requires request_id and request_created_at."
            )
        result = catalog.begin_lifecycle(
            services.database,
            identity.actor(),
            app_id,
            action,
            control_revision,
            request_id,
            _timestamp_text(arguments),
            request_window=services.config.source_submission.request_window,
        )
        output["operation"] = operation_view(result.operation)
        _fill_manage_app(services, actor, app_id, output)
        return tool_result(services.config, output)
    if action == "retry":
        _reject_fields(arguments, {"request_id", "request_created_at"})
        if not request_id or not created_at:
            return tool_error("retry requires request_id and request_created_at.")
        operation = catalog.queue_retry(
            services.database,
            identity.actor(),
            app_id,
            request_id,
            _timestamp_text(arguments),
            request_window=services.config.source_submission.request_window,
        )
        output["operation"] = operation_view(operation)
        _fill_manage_app(services, actor, app_id, output)
        return tool_result(services.config, output)
    return tool_error(
        "action must be start, stop or retry. Delete, visibility, team editing "
        "and restore use the Easley CLI or HTTP API."
    )


def _fill_manage_app(
    services: Services, actor: catalog.Actor, app_id: str, output: dict[str, Any]
) -> None:
    try:
        app = catalog.get_app(services.database, actor, app_id)
    except catalog.AppNotFound:
        return
    output["app"] = app_view(
        services.database, services.config, actor, app
    )


def _reject_fields(arguments: dict[str, Any], allowed: set[str]) -> None:
    for name in (
        "control_revision",
        "public",
        "enabled",
        "version",
        "base_version",
        "request_id",
        "request_created_at",
        "confirm",
    ):
        if name in allowed:
            continue
        value = arguments.get(name)
        if value is not None and value != "":
            raise ValueError(
                f"{name} is not valid for {arguments.get('action')}."
            )


def _read_range(
    services: Services,
    stored: bytes,
    *,
    offset: int,
    max_bytes: int,
    encoding: str,
    stored_sha256: str,
) -> dict[str, Any]:
    size = len(stored)
    if offset < 0 or offset > size:
        raise ValueError("Offset must be within the file.")
    actual_sha = hashlib.sha256(stored).hexdigest()
    if not encoding:
        try:
            stored.decode("utf-8")
            encoding = "utf8"
        except UnicodeDecodeError:
            encoding = "base64"
    if encoding not in ("utf8", "base64"):
        raise ValueError("Encoding must be utf8 or base64.")
    if offset > 0 and not stored_sha256:
        raise ValueError(
            "A continuation read requires stored_sha256 from the previous reply."
        )
    if offset > 0 and stored_sha256 != actual_sha:
        raise ValueError("The source changed; start a new read.")
    limit = services.config.source_submission.read_bytes
    if max_bytes <= 0:
        max_bytes = limit
    limit = max(1, min(max_bytes, limit))
    end = min(offset + limit, size)
    window = stored[offset:end]
    if encoding == "utf8":
        if offset > 0 and offset < size and (stored[offset] & 0xC0) == 0x80:
            raise ValueError(
                "Offset is inside a UTF-8 character; use a character boundary."
            )
        try:
            window.decode("utf-8")
        except UnicodeDecodeError:
            while end > offset and end < size and (stored[end] & 0xC0) == 0x80:
                end -= 1
            window = stored[offset:end]
        content = window.decode("utf-8")
    else:
        content = base64.b64encode(window).decode("ascii")
    return {
        "encoding": encoding,
        "content": content,
        "offset": offset,
        "next_offset": end,
        "eof": end == size,
        "stored_size": size,
        "stored_sha256": actual_sha,
        "effective_limit": limit,
    }


def _optional_int(arguments: dict[str, Any], name: str) -> int | None:
    value = arguments.get(name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer.")  # noqa: TRY004
    return value


def _api_scopes(arguments: dict[str, Any]) -> list[str]:
    """Validate requested API scopes, defaulting to read access."""
    raw = arguments.get("scopes")
    if raw is None or raw == []:
        return ["apps:read"]
    if not isinstance(raw, list):
        raise ValueError(
            "scopes must be an array containing apps:read, apps:manage or "
            "apps:use."
        )
    selected: list[str] = []
    for item in raw:
        if not isinstance(item, str) or item not in _API_SCOPES:
            raise ValueError(
                "scopes may contain only apps:read, apps:manage and apps:use."
            )
        if item not in selected:
            selected.append(item)
    return selected


def _issue_api_access(
    services: Services, identity: Identity, arguments: dict[str, Any]
) -> types.CallToolResult:
    output = services.oauth.issue_api_access(
        token_id=identity.token_id,
        user_id=identity.user_id,
        workspace_id=identity.workspace_id,
        scopes=_api_scopes(arguments),
    )
    output["exchange_url"] = services.config.base_url + _EXCHANGE_PATH
    return tool_result(services.config, output)


_HANDLERS = {
    "create_app": _create_app,
    "deploy_app": _deploy_app,
    "get_app": _get_app,
    "issue_api_access": _issue_api_access,
    "list_apps": _list_apps,
    "manage_app": _manage_app,
}


# ----------------------------------------------------------------------
# Versioned block resources
# ----------------------------------------------------------------------


def _register_block_resources(server) -> None:
    files: dict[str, str] = {}
    for version in _catalog.customers_versions():
        try:
            release = _catalog.customers_files(version)
        except (OSError, ValueError):
            _LOG.exception("load Customers release %s", version)
            continue
        for path, data in release.items():
            files[f"easley://customers/{version}/{path}"] = data.decode(
                "utf-8", "replace"
            )

    @server.list_resources()
    async def list_resources() -> list[types.Resource]:
        return [
            types.Resource(uri=uri, name=uri, mimeType="text/plain")
            for uri in files
        ]

    @server.read_resource()
    async def read_resource(uri) -> list:
        from mcp.server.lowlevel.helper_types import ReadResourceContents

        text = files.get(str(uri))
        if text is None:
            raise ValueError("That resource was not found.")
        return [ReadResourceContents(content=text, mime_type="text/plain")]
