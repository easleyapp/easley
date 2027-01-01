"""Identity, safe tool results and read-only app projections for MCP.

The adapter resolves one OAuth access token to a workspace member, maps core
failures to stable Easley-facing messages and reads app, operation and history
facts through the catalog and ORM. It performs no source, provider or lifecycle
work.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from mcp import types
from sqlalchemy import select

from ..apps import catalog
from ..config import Config
from ..domains.projections import (
    app_domain_projection,
    native_url,
    preferred_url,
)
from ..gateway import serving_decision
from ..identity.credentials import stamp, utcnow
from ..identity.dev import ensure_dev_workspace_and_user, matches_dev_token
from ..identity.oauth import OAuthService
from ..membership import is_removed
from ..store import models
from ..store.database import Database

_LOG = logging.getLogger(__name__)

INTERNAL_ERROR_MESSAGE = (
    "Easley could not complete this request. Try again, or contact your "
    "workspace operator if it continues."
)

SCOPE_MCP = "mcp"
POLL_AFTER_MS = 5000
_PUBLIC_STAGES = frozenset(
    {
        "capacity",
        "validate",
        "configure",
        "package",
        "build",
        "deploy",
        "start",
        "verify",
        "activate",
        "stopping",
        "destroying",
    }
)
_TERMINAL_OPERATION_STATES = frozenset(
    {"completed", "failed", "skipped", "cancelled"}
)


@dataclass(frozen=True, slots=True)
class Identity:
    """One authenticated MCP caller bound to a workspace member."""

    user_id: int
    workspace_id: int
    email: str
    token_id: int
    expires_at: str

    def actor(self) -> catalog.Actor:
        """Return the core catalog actor for this caller's workspace."""
        return catalog.Actor(
            workspace_id=self.workspace_id,
            user_id=self.user_id,
            can_read=True,
            can_manage=True,
            can_use=True,
            audit_source="mcp",
        )


def verify_identity(
    database: Database,
    oauth: OAuthService,
    config: Config,
    token: str,
) -> tuple[str, Identity | None]:
    """Resolve a bearer token to a live MCP identity.

    Returns ``ok``, ``unauthorized`` or ``insufficient_scope`` so the transport
    can send the matching RFC 9728 challenge without disclosing token state.
    """
    if matches_dev_token(config, token):
        moment = utcnow()
        try:
            result = ensure_dev_workspace_and_user(
                database,
                config.dev_email,
                config.dev_workspace_domain,
                moment,
                member_limit=config.workspace_member_limit,
            )
        except Exception as exc:  # noqa: BLE001 - auth boundary fails closed
            _LOG.warning(
                "MCP dev identity provisioning failed: %s",
                type(exc).__name__,
            )
            return "unauthorized", None
        return "ok", Identity(
            user_id=result.user.id,
            workspace_id=result.workspace.id,
            email=result.user.email,
            token_id=0,
            expires_at=stamp(moment + timedelta(hours=1)),
        )

    if not token or len(token.encode("utf-8", "ignore")) > 4096:
        return "unauthorized", None
    access = oauth.authenticate_access(token, resource=config.mcp_resource)
    if access is None:
        return "unauthorized", None
    if SCOPE_MCP not in access.scope.split():
        return "insufficient_scope", None
    with database.read() as session:
        user = session.get(models.User, access.user_id)
        if user is None or is_removed(session, access.user_id):
            return "unauthorized", None
        workspace = session.get(models.Workspace, user.workspace_id)
        if workspace is None:
            return "unauthorized", None
        return "ok", Identity(
            user_id=user.id,
            workspace_id=workspace.id,
            email=user.email,
            token_id=access.id or 0,
            expires_at=access.expires_at,
        )


def tool_result(
    config: Config, output: dict[str, Any]
) -> types.CallToolResult:
    """Return one structured result within the configured result budget."""
    text = json.dumps(output, ensure_ascii=False, separators=(",", ":"))
    # The SDK sends the JSON twice: as text content and structured content,
    # then adds the protocol envelope.
    if len(text.encode("utf-8")) * 2 + 256 > config.source_submission.tool_result_bytes:
        return budget_error()
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        structuredContent=output,
    )


def budget_error() -> types.CallToolResult:
    """Return the bounded response-budget failure result."""
    return tool_error(
        "The response exceeded the configured result budget. Request a smaller "
        "max_bytes or one metadata page."
    )


def tool_error(message: str) -> types.CallToolResult:
    """Return one Easley-facing tool failure without internal detail."""
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=message)],
        isError=True,
    )


def app_error(exc: BaseException) -> types.CallToolResult:
    """Map a catalog, submission or publication failure to a safe result."""
    code = getattr(exc, "code", "") or ""
    message = getattr(exc, "message", "") or str(exc)
    retryable = bool(getattr(exc, "retryable", False))
    if code in ("app_not_found", "operation_not_found"):
        return tool_error("That app was not found. Use the app_id from list_apps.")
    if code == "not_creator":
        return tool_error("You do not have permission to change this app.")
    if code in ("version_conflict", "lifecycle_conflict"):
        return tool_error(
            "The app changed since this request. Read the current "
            "source_version and control_revision, then try again."
        )
    if code == "submission_revision_conflict":
        return tool_error(
            "This submission changed. Inspect it and retry with the current "
            "submission_revision."
        )
    if code == "lifecycle_busy":
        return tool_error(
            "Easley is already changing this app. Read the current app and try "
            "again."
        )
    if code == "app_stopped":
        return tool_error("That app is stopped. Start it before deploying.")
    if code == "operator_action_unsupported":
        return tool_error(
            "Operator-initiated app changes are not supported. Use the app "
            "creator's account."
        )
    if code == "request_id_reused":
        return tool_error(
            "That request ID was already used with different input. Use a new "
            "request ID."
        )
    if code == "request_expired":
        return tool_error(
            "That request is outside the accepted retry window. Start a new "
            "request."
        )
    if code == "operation_expired":
        return tool_error("That submission expired. Start a new submission.")
    if code == "workspace_app_limit_reached":
        return tool_error(
            "Your workspace has no free app slot. Delete an existing app before "
            "creating another. Stopped apps still count toward this limit. "
            "[workspace_app_limit_reached, nonretryable]"
        )
    if code == "app_deleting":
        return tool_error(
            "That app is being deleted and cannot accept source changes."
        )
    if code == "publication_pending":
        return tool_error(
            "Easley is still finishing this publication. Poll its result and "
            "retry. [publication_pending, retryable]"
        )
    if code == "recovery_required":
        return tool_error(
            "Easley is reconciling this app's source. Poll the submission result "
            "and retry. [recovery_required, retryable]"
        )
    if code == "staging_unavailable":
        return tool_error(
            "Easley temporarily cannot accept more source work. Try again "
            "shortly. [staging_unavailable, retryable]"
        )
    if code == "already_published":
        return tool_error(
            "That submission was already published. Read the app to see its "
            "current source version."
        )
    if code == "already_cancelled":
        return tool_error("That submission was already cancelled.")
    if code in (
        "limit_exceeded",
        "invalid_request",
        "file_incomplete",
        "file_not_found",
        "upload_incomplete",
        "validation_failed",
        "source_changed",
    ):
        return tool_error(_bare_code_message(code, message))
    if code in ("internal_error", "store_invalid"):
        _LOG.error("MCP request failed", exc_info=exc)
        return tool_error(INTERNAL_ERROR_MESSAGE)
    if message:
        suffix = ", retryable" if retryable else ", nonretryable"
        return tool_error(f"{message} [{code or 'invalid_request'}{suffix}]")
    _LOG.error("MCP request failed", exc_info=exc)
    return tool_error(INTERNAL_ERROR_MESSAGE)


def _bare_code_message(code: str, message: str) -> str:
    if code == "limit_exceeded":
        return "The request exceeded an Easley source limit."
    if code in ("file_incomplete", "upload_incomplete"):
        return (
            "The source transfer is incomplete. Finish the upload before "
            "publishing."
        )
    if code == "file_not_found":
        return "That file was not found in the app's source."
    return message or "Check the request arguments and try again."


def require_app_id(raw: str) -> str:
    """Accept only the opaque app identifier, not a name or kind path."""
    value = (raw or "").strip()
    if not value:
        raise ValueError(
            "app_id is required; use the immutable app_id from create_app or "
            "list_apps."
        )
    if "/" in value or " " in value or len(value) > 128:
        raise ValueError(
            "Use the opaque app_id returned by create_app or list_apps, not an "
            "app name or kind path."
        )
    return value


def parse_instant(value: Any, *, field: str) -> datetime:
    """Parse one client timestamp as an aware UTC instant."""
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value.strip():
        try:
            moment = datetime.fromisoformat(value.strip())
        except ValueError:
            raise ValueError(f"{field} must be an RFC 3339 timestamp.") from None
    else:
        raise ValueError(f"{field} is required.")
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError(f"{field} must include a UTC offset.")
    return moment.astimezone(UTC)


def app_origin_url(config: Config, origin: str) -> str:
    """Return the immutable native app address for one stored origin label."""
    return native_url(config, origin)


def app_view(
    database: Database,
    config: Config,
    actor: catalog.Actor,
    app: catalog.App,
    operation: models.AppOperation | None = None,
) -> dict[str, Any]:
    """Project one stored app into the public MCP app view."""
    decision = serving_decision(app)
    manage = actor.can_manage and actor.user_id == app.creator_id
    busy = app.busy
    deleting = app.deleting
    with database.read() as session:
        creator_email = session.scalar(
            select(models.User.email).where(models.User.id == app.creator_id)
        )
        domains = app_domain_projection(
            session, config, app, datetime.now(UTC)
        )
        if operation is None:
            operation = latest_operation(session, app.id)
        can_start = (
            manage
            and app.current_version > 0
            and not busy
            and not deleting
            and not decision.available
            and not catalog.start_blocked_by_deployment(session, app)
        )
    app_url = native_url(config, app.origin)
    status = app.state
    availability = decision.outcome
    if app.current_version == 0 and not deleting and app.desired == "running":
        status = "empty"
        availability = "pending"
    can_edit = (
        not app.deleted
        and not deleting
        and actor.can_manage
        and (app.creator_id == actor.user_id or app.team_editing)
    )
    view: dict[str, Any] = {
        "id": app.id,
        "name": app.name,
        "url": app_url,
        "preferred_url": preferred_url(domains, app_url),
        "domains": domains,
        "creator_email": creator_email or "",
        "source_version": app.current_version,
        "active_version": app.active_version,
        "status": status,
        "desired": app.desired,
        "availability": availability,
        "control_revision": app.control_revision,
        "public": app.public,
        "team_editing": app.team_editing,
        "can_manage": manage,
        "can_edit": can_edit,
        "can_change_team_editing": manage and not busy and not deleting,
        "can_start": can_start,
        "can_stop": (
            manage
            and not busy
            and not deleting
            and decision.available
            and app.desired == "running"
            and app.state != "stopped"
        ),
        "can_delete": (
            manage
            and not busy
            and not app.deleted
            and (not deleting or app.state == "failed")
        ),
        "can_change_visibility": manage and not busy and not deleting,
        "busy": busy,
        "created_at": app.created_at,
        "updated_at": app.updated_at,
    }
    if app.digest:
        view["source_digest"] = app.digest
    if operation is not None and operation.kind != "create":
        view["operation"] = operation_view(operation)
    return view


def latest_operation(
    session, app_id: str
) -> models.AppOperation | None:
    """Return the newest non-create operation for one app."""
    return session.scalars(
        select(models.AppOperation)
        .where(
            models.AppOperation.app_id == app_id,
            models.AppOperation.kind != "create",
        )
        .order_by(models.AppOperation.id.desc())
        .limit(1)
    ).first()


def operation_view(
    operation: models.AppOperation,
    *,
    include_detail: bool = True,
) -> dict[str, Any]:
    """Project one durable operation without provider diagnostics or logs."""
    view: dict[str, Any] = {
        "id": operation.id,
        "app_id": operation.app_id,
        "kind": operation.kind,
        "state": operation.state,
    }
    if operation.stage:
        view["stage"] = operation.stage
    if include_detail and operation.detail:
        view["detail"] = operation.detail
    if operation.source_version:
        view["source_version"] = operation.source_version
    if operation.control_revision:
        view["control_revision"] = operation.control_revision
    stages = _public_stages(operation)
    if stages:
        view["stages"] = stages
    view["created_at"] = operation.created_at
    view["updated_at"] = operation.updated_at
    if operation.started_at:
        view["started_at"] = operation.started_at
    if operation.finished_at:
        view["finished_at"] = operation.finished_at
    if operation.state not in _TERMINAL_OPERATION_STATES:
        view["poll_after_ms"] = POLL_AFTER_MS
        if stages:
            view["stage_started_at"] = stages[-1]["started_at"]
    return view


def _public_stages(operation: models.AppOperation) -> list[dict[str, Any]]:
    try:
        raw = json.loads(operation.stages or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", ""))
        if name not in _PUBLIC_STAGES or not item.get("started_at"):
            continue
        stage: dict[str, Any] = {
            "name": name,
            "started_at": str(item.get("started_at")),
        }
        if item.get("finished_at"):
            stage["finished_at"] = str(item["finished_at"])
        duration = item.get("duration_ms", 0)
        stage["duration_ms"] = (
            max(0, min(int(duration), 2**63 - 1))
            if isinstance(duration, (int, float))
            else 0
        )
        stage["outcome"] = str(item.get("outcome", ""))
        out.append(stage)
    return out[:64]


def workspace_summary(
    database: Database, actor: catalog.Actor, default_app_limit: int
) -> dict[str, Any]:
    """Return the plan and shared app allowance for the caller's workspace."""
    summary = catalog.workspace_summary(
        database, actor, default_app_limit=default_app_limit
    )
    return {
        "plan": summary.plan,
        "app_quota": {
            "limit": summary.app_quota.limit,
            "used": summary.app_quota.used,
            "remaining": summary.app_quota.remaining,
        },
    }


def inline_tree_digest(files: list[tuple[str, bytes]]) -> str:
    """Hash the complete decoded inline tree with the inline-v1 identity."""
    entries = [
        [path, len(content), hashlib.sha256(content).hexdigest()]
        for path, content in files
    ]
    raw = json.dumps(
        ["inline-v1", entries], ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def starter_inline_digest(selection: str) -> str:
    """Commit one starter selection without binding its expanded bytes."""
    raw = json.dumps(
        ["inline-v1", "starter", selection],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def derive_request_id(base: str, suffix: str) -> str:
    """Return the bounded derived request identity."""
    if len(base) + 1 + len(suffix) <= 128:
        return base + "#" + suffix
    digest = hashlib.sha256(base.encode("utf-8")).hexdigest()
    return suffix + "-" + digest[:32]


def encode_chunk(content: bytes) -> tuple[str, str]:
    """Return content and encoding for one staging mutation."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return base64.b64encode(content).decode("ascii"), "base64"
    return text, "utf8"
