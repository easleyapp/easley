"""Bearer-authenticated JSON adapters for the public ``/api/v1`` contract.

The app catalog owns identity, quota, visibility, team editing and durable
lifecycle intents. This module owns only the HTTP translation: bearer scope
checks, strict JSON bodies, stable error envelopes, keyset list paging, safe app
and operation projections, and accepted-operation responses.

Credentials are API-audience OAuth access tokens. Browser cookies, MCP tokens,
app keys and refresh tokens never authorize this API.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import or_, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from sqlalchemy.exc import SQLAlchemyError

from .activity import AUTH_API
from .apps import catalog, inspection
from .apps.publication import PublishRequest
from .apps.submissions import (
    BeginRequest,
    CancelRequest,
    SubmissionActor,
    SubmissionError,
    WriteRequest,
)
from .config import MIN_SOURCE_READ_PROGRESS, Config
from .domains.projections import (
    app_domain_projection as _app_domains,
    native_url as _native_url,
    preferred_url as _preferred_url,
)
from .gateway import serving_decision
from .identity import handoff
from .identity.credentials import new_token
from .identity.dev import ensure_dev_workspace_and_user, matches_dev_token
from .identity.http import InvalidForm, bearer_token, bounded_body
from .identity.signup import IdentityError
from .membership import active_member_condition
from .source.validate import (
    DOCKERFILE_PATH,
    DOCKERIGNORE_PATH,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_REQUEST_BODY,
    MAX_TOTAL_BYTES,
)
from .store import models
from .store.database import Database

router = APIRouter()
_LOG = logging.getLogger(__name__)

API_VERSION = "v1"
PAGE_DEFAULT = 50
PAGE_MAX = 100
CURSOR_MAX = 512
JSON_MAX = 1 << 20
CHUNK_JSON_OVERHEAD = 2048
POLL_AFTER_MS = 5000
PUBLIC_STAGE_LIMIT = 32
_SQLITE_INT_MAX = (1 << 63) - 1
_MAX_STAGE_MS = 24 * 60 * 60 * 1000
_FUTURE_SKEW = timedelta(minutes=5)
_NO_STORE = {"Cache-Control": "no-store"}

_SCOPES = ("apps:read", "apps:manage", "apps:use")
_READ = "apps:read"
_MANAGE = "apps:manage"
_USE = "apps:use"

_API_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})

_SAFE_FAILURES = frozenset({
    "Easley could not complete this request.",
    "Easley could not complete this request. Try again, or contact your workspace operator if it continues.",
    "Easley could not load this app.",
    "Easley could not obtain build capacity. Try again shortly.",
    "Easley could not prepare this app's hosting.",
    "Easley is already changing this app. Poll the app until its current operation finishes.",
    "Only the app creator can change its source.",
    "Only the app creator can manage this app.",
    "That app has no accepted source yet.",
    "That app is being deleted.",
    "That app is stopped. Start it before deploying.",
    "That app was not found.",
    "That call exceeds a configured limit. Divide it into smaller calls.",
    "That operation already finished.",
    "That operation was not found.",
    "That request ID was already used with different input. Use a new request ID.",
    "That request is too old to retry. Reload and try again.",
    "That request is too old to retry. Start a new submission.",
    "That submission call was not valid for the current state.",
    "That submission changed since your last call. Inspect it and retry with the current revision.",
    "That submission expired. Start a new submission.",
    "That submission was already cancelled.",
    "That submission was not found.",
    "The accepted source for this app is unavailable.",
    "The accepted source for this operation is unavailable.",
    "The app changed before this release could be activated.",
    "The app changed before this release could be built.",
})
_SAFE_SKIPPED = {
    "app is no longer running": "This app is no longer running, so Easley skipped this operation.",
    "source revision was superseded": "A newer source revision replaced this operation's source, so Easley skipped it.",
    "a lifecycle operation is in progress": "A lifecycle change replaced this operation, so Easley skipped it.",
    "app is already deleted": "This app was already deleted, so Easley skipped this operation.",
    "lifecycle control revision was superseded": "A newer lifecycle request replaced this operation, so Easley skipped it.",
}
_PUBLIC_PHASES = frozenset({
    "capacity",
    "validate",
    "configure",
    "package",
    "build",
    "deploy",
    "start",
    "verify",
    "activate",
    "starting",
    "stopping",
    "destroying",
})
_LIFECYCLE_STAGES = frozenset({"starting", "stopping", "destroying"})
_TERMINAL_OPERATIONS = frozenset({"completed", "failed", "skipped", "cancelled"})
_PUBLIC_OPERATION_STAGES = _PUBLIC_PHASES | _TERMINAL_OPERATIONS | {
    "created", "queued", "stop", "delete", "provider-removed", "files-removed",
}
_BUSY_STATES = frozenset({"starting", "stopping", "deleting"})
_APP_ID = re.compile(r"app_[0-9a-f]{32}")
_CURSOR_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
_INTEGER = re.compile(r"[+-]?[0-9]+")

_STATUS = {
    "invalid_request": 400,
    "validation_failed": 400,
    "unauthorized": 401,
    "insufficient_scope": 403,
    "forbidden": 403,
    "not_creator": 403,
    "operator_action_unsupported": 403,
    "not_found": 404,
    "app_not_found": 404,
    "operation_not_found": 404,
    "file_not_found": 404,
    "upload_not_found": 404,
    "version_conflict": 409,
    "request_id_reused": 409,
    "app_deleting": 409,
    "lifecycle_busy": 409,
    "app_stopped": 409,
    "operation_conflict": 409,
    "workspace_app_limit_reached": 409,
    "submission_revision_conflict": 409,
    "upload_offset_conflict": 409,
    "upload_incomplete": 409,
    "file_incomplete": 409,
    "file_hash_mismatch": 409,
    "patch_missing": 409,
    "patch_ambiguous": 409,
    "source_changed": 409,
    "publication_pending": 409,
    "already_published": 409,
    "already_cancelled": 409,
    "operation_expired": 410,
    "request_expired": 410,
    "limit_exceeded": 413,
    "staging_unavailable": 503,
    "staged_source_unavailable": 503,
    "recovery_required": 503,
    "runtime_unavailable": 503,
    "service_unavailable": 503,
    "internal_error": 500,
}

_MESSAGES = {
    "invalid_request": "That request is not valid for the current state.",
    "validation_failed": "That source did not pass validation. Read the reported issues and correct those files.",
    "not_creator": "Only the app creator can change this app's lifecycle, visibility or editing setting. Source changes require the creator or enabled team editing.",
    "not_found": "That resource was not found.",
    "app_not_found": "That app was not found.",
    "operation_not_found": "That operation was not found.",
    "version_conflict": "The app source changed. Read the current source and start a new submission.",
    "request_id_reused": "That request ID was already used with different input. Use a new request ID.",
    "app_deleting": "That app is being deleted.",
    "lifecycle_busy": "Easley is already changing this app. Poll the app until its current operation finishes.",
    "app_stopped": "That app is stopped. Start it explicitly before retrying.",
    "operation_conflict": "That operation conflicts with the app's current state.",
    "submission_revision_conflict": "This submission changed. Inspect it and retry with the current submission revision.",
    "upload_offset_conflict": "That chunk does not start at the acknowledged offset. Inspect the upload and resume from next_offset.",
    "upload_incomplete": "That file still has an unfinished upload.",
    "upload_not_found": "That upload was not found.",
    "file_incomplete": "That file is not complete yet.",
    "file_not_found": "That file was not found.",
    "file_hash_mismatch": "That file does not match the size or hash it was declared with.",
    "patch_missing": "A patch target was not found in the current file.",
    "patch_ambiguous": "A patch target matches more than once; include more context.",
    "source_changed": "The app source changed. Start a new read or submission.",
    "publication_pending": "Easley is still checking this publication. Poll its result instead of retrying.",
    "already_published": "That submission was already published.",
    "already_cancelled": "That submission was already cancelled.",
    "operation_expired": "That submission expired. Start a new submission.",
    "request_expired": "That request is too old to retry. Start a new request.",
    "limit_exceeded": "That request exceeds an Easley source or request limit.",
    "staging_unavailable": "Easley cannot stage that change right now. Try again shortly.",
    "staged_source_unavailable": "Easley could not use the staged source. Cancel this submission and upload those files again.",
    "recovery_required": "Easley is recovering this app's source. Poll the app before retrying.",
    "runtime_unavailable": "Easley cannot reach this app's runtime right now. Try again shortly.",
    "service_unavailable": "Easley is temporarily unable to accept this work.",
    "internal_error": "Easley could not complete this request. Try again, or contact your workspace operator if it continues.",
}


class _APIError(Exception):
    """A safe API refusal with an explicit status and code."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        challenge: str | None = None,
        allow: str | None = None,
    ) -> None:
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
        self.challenge = challenge
        self.allow = allow
        super().__init__(message)


class _InvalidBody(Exception):
    """The request body did not decode as the endpoint's JSON shape."""


@dataclass(frozen=True, slots=True)
class _Caller:
    actor: catalog.Actor
    token_id: int


def _request_id() -> str:
    return "req_" + new_token()[:32]


def _json(payload: Any, status: int = 200, request_id: str = "", headers=None):
    return JSONResponse(
        payload,
        status_code=status,
        headers={
            "X-Request-Id": request_id or _request_id(),
            **_NO_STORE,
            **(headers or {}),
        },
    )


def _error(
    status: int,
    code: str,
    message: str,
    request_id: str,
    *,
    retryable: bool = False,
    challenge: str | None = None,
    allow: str | None = None,
) -> JSONResponse:
    headers: dict[str, str] = {}
    if challenge:
        headers["WWW-Authenticate"] = challenge
    if allow:
        headers["Allow"] = allow
    return _json(
        {
            "error": {
                "code": code,
                "message": message,
                "retryable": retryable,
                "request_id": request_id,
            }
        },
        status,
        request_id,
        headers,
    )


def _metadata_challenge(config: Config) -> str:
    return (
        'Bearer resource_metadata="'
        + config.base_url
        + '/.well-known/oauth-protected-resource/api"'
    )


def _scope_challenge(config: Config, need: str) -> str:
    scope = _READ
    if need == "manage":
        scope = _MANAGE
    elif need == "use":
        scope = _USE
    return (
        'Bearer error="insufficient_scope", scope="'
        + scope
        + '", resource_metadata="'
        + config.base_url
        + '/.well-known/oauth-protected-resource/api"'
    )


def _authenticate(request: Request, need: str) -> _Caller:
    app = request.app.state
    config: Config = app.config
    token = bearer_token(request)
    if token is None:
        raise _APIError(
            401,
            "unauthorized",
            "A valid API bearer token is required.",
            challenge=_metadata_challenge(config),
        )
    if matches_dev_token(config, token):
        try:
            identity = ensure_dev_workspace_and_user(
                app.database, config.dev_email, config.dev_workspace_domain,
                member_limit=config.workspace_member_limit,
            )
        except (IdentityError, SQLAlchemyError) as exc:
            _LOG.warning("API dev identity provisioning failed: %s", type(exc).__name__)
            raise _APIError(
                401, "unauthorized", "A valid API bearer token is required.",
                challenge=_metadata_challenge(config),
            ) from None
        return _Caller(catalog.Actor(
            workspace_id=identity.workspace.id, user_id=identity.user.id,
            can_read=True, can_manage=True, can_use=True, audit_source="api",
        ), token_id=0)
    access = app.oauth.authenticate_access(token, resource=config.api_resource)
    if access is None:
        raise _APIError(
            401,
            "unauthorized",
            "A valid API bearer token is required.",
            challenge=_metadata_challenge(config),
        )
    scope = frozenset(access.scope.split())
    if not scope.intersection(_SCOPES):
        raise _APIError(
            403,
            "insufficient_scope",
            "This token does not grant API app access.",
            challenge=_scope_challenge(config, need),
        )
    manage = _MANAGE in scope
    read = manage or _READ in scope
    if need == "read" and not read:
        raise _APIError(
            403,
            "insufficient_scope",
            "This token does not grant API app read access.",
            challenge=_scope_challenge(config, need),
        )
    if need == "manage" and not manage:
        raise _APIError(
            403,
            "insufficient_scope",
            "This token does not grant the apps:manage scope.",
            challenge=_scope_challenge(config, need),
        )
    if need == "use" and _USE not in scope:
        raise _APIError(
            403,
            "insufficient_scope",
            "This token does not grant the apps:use scope.",
            challenge=_scope_challenge(config, need),
        )
    with app.database.read() as session:
        found = session.execute(
            select(models.User, models.Workspace)
            .join(models.Workspace, models.User.workspace_id == models.Workspace.id)
            .where(models.User.id == access.user_id, active_member_condition(models.User.id))
        ).one_or_none()
    if found is None:
        raise _APIError(
            401,
            "unauthorized",
            "A valid API bearer token is required.",
            challenge=_metadata_challenge(config),
        )
    user, workspace = found
    actor = catalog.Actor(
        workspace_id=workspace.id,
        user_id=user.id,
        can_read=read,
        can_manage=manage,
        can_use=_USE in scope,
        audit_source="api",
    )
    return _Caller(actor, access.id)


# ---------------------------------------------------------------------------
# Request decoding
# ---------------------------------------------------------------------------


def _invalid_body() -> _APIError:
    return _APIError(
        400,
        "invalid_request",
        "The request body is not valid JSON for this endpoint.",
    )


async def _json_body(request: Request, limit: int = JSON_MAX) -> dict[str, Any]:
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/json":
        raise _APIError(
            415,
            "unsupported_media_type",
            "Send this request as application/json.",
        )
    try:
        raw = await bounded_body(request, limit)
    except InvalidForm:
        raise _APIError(
            413,
            "limit_exceeded",
            _MESSAGES["limit_exceeded"],
        ) from None
    try:
        text = raw.decode("utf-8")
        decoder = json.JSONDecoder(
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value))
        )
        payload, end = decoder.raw_decode(text)
    except (UnicodeError, ValueError):
        raise _invalid_body() from None
    if text[end:].strip():
        raise _APIError(
            400,
            "invalid_request",
            "The request body must contain exactly one JSON object.",
        )
    if not isinstance(payload, dict):
        raise _invalid_body()
    return payload


def _reject_unknown(payload: dict[str, Any], allowed: set[str]) -> None:
    if any(name not in allowed for name in payload):
        raise _invalid_body()


def _string(payload: dict[str, Any], name: str, default: str = "") -> str:
    if name not in payload:
        return default
    value = payload[name]
    if not isinstance(value, str):
        raise _invalid_body()
    return value


def _bool(payload: dict[str, Any], name: str) -> bool | None:
    if name not in payload:
        return None
    value = payload[name]
    if not isinstance(value, bool):
        raise _invalid_body()
    return value


def _integer(payload: dict[str, Any], name: str) -> int | None:
    if name not in payload:
        return None
    value = payload[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise _invalid_body()
    return value


def _timestamp_text(payload: dict[str, Any]) -> str:
    """Return the validated request timestamp without narrowing nanoseconds."""
    _timestamp(payload)
    return _string(payload, "request_created_at")


def _timestamp(payload: dict[str, Any]) -> datetime:
    request_id = _string(payload, "request_id")
    created_at = _string(payload, "request_created_at")
    if not request_id or not created_at:
        raise _APIError(
            400,
            "invalid_request",
            "request_id and request_created_at are required.",
        )
    if _TIMESTAMP.fullmatch(created_at) is None:
        raise _APIError(
            400,
            "invalid_request",
            "request_created_at must be an RFC 3339 timestamp.",
        )
    try:
        value = datetime.fromisoformat(created_at)
    except ValueError:
        raise _APIError(
            400,
            "invalid_request",
            "request_created_at must be an RFC 3339 timestamp.",
        ) from None
    if value.tzinfo is None or value.utcoffset() is None:
        raise _APIError(
            400,
            "invalid_request",
            "request_created_at must be an RFC 3339 timestamp.",
        )
    return value.astimezone(UTC)


def _request_id_field(payload: dict[str, Any]) -> str:
    value = _string(payload, "request_id")
    if not value:
        raise _APIError(
            400,
            "invalid_request",
            "request_id and request_created_at are required.",
        )
    return value


# ---------------------------------------------------------------------------
# Response projections
# ---------------------------------------------------------------------------


def _parse_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        value = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return None
    return value.astimezone(UTC)


def _api_time(raw: str | datetime | None) -> str:
    if isinstance(raw, datetime):
        value = raw if raw.tzinfo is not None else raw.replace(tzinfo=UTC)
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    value = _parse_time(raw)
    if value is None:
        return ""
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _availability(app: Any) -> str:
    """Return the gateway's serving outcome for one app."""
    return serving_decision(app).outcome


def _latest_operation(session, app: Any):
    return session.scalars(
        select(models.AppOperation)
        .where(
            models.AppOperation.app_id == app.id,
            or_(
                models.AppOperation.kind.in_(("deploy", "retry", "create")),
                models.AppOperation.id == app.lifecycle_action_id,
            ),
        )
        .order_by(models.AppOperation.id.desc())
        .limit(1)
    ).first()


def _public_stage_name(stage: str) -> str:
    if stage in _PUBLIC_PHASES:
        return stage
    return ""


def _public_stage_outcome(outcome: str) -> str:
    return outcome if outcome in ("running", "completed", "failed") else "unknown"


def _public_stage_duration(value: Any) -> int:
    try:
        duration = int(value)
    except (TypeError, ValueError):
        return 0
    if duration < 0:
        return 0
    return min(duration, _MAX_STAGE_MS)


def _add_duration(left: int, right: int) -> int:
    if left >= _MAX_STAGE_MS - right:
        return _MAX_STAGE_MS
    return left + right


def _public_stages(raw: str, operation: Any) -> list[dict[str, Any]]:
    try:
        values = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(values, list):
        return []
    out: list[dict[str, Any]] = []
    for value in values:
        if not isinstance(value, dict):
            continue
        name = _public_stage_name(str(value.get("name", "")))
        started_at = value.get("started_at")
        if not name or not isinstance(started_at, str) or _parse_time(started_at) is None:
            continue
        outcome = _public_stage_outcome(str(value.get("outcome", "")))
        duration = _public_stage_duration(value.get("duration_ms", 0))
        finished_at = value.get("finished_at")
        if out and out[-1]["name"] == name:
            last = out[-1]
            last["duration_ms"] = _add_duration(last["duration_ms"], duration)
            if outcome == "running":
                last.pop("finished_at", None)
                last["outcome"] = "running"
            else:
                if isinstance(finished_at, str) and finished_at:
                    last["finished_at"] = _api_time(finished_at)
                else:
                    last.pop("finished_at", None)
                if outcome == "failed" or last["outcome"] == "failed":
                    last["outcome"] = "failed"
                else:
                    last["outcome"] = outcome
            continue
        item: dict[str, Any] = {
            "name": name,
            "started_at": _api_time(started_at),
            "duration_ms": duration,
            "outcome": outcome,
        }
        if isinstance(finished_at, str) and finished_at:
            item["finished_at"] = _api_time(finished_at)
        out.append(item)
    if not out:
        return []
    if len(out) <= PUBLIC_STAGE_LIMIT:
        return out
    keep = [False] * len(out)
    kept = 0
    for name in ("capacity", "package", "build", "deploy", "verify", "activate"):
        for index, item in enumerate(out):
            if item["name"] == name:
                keep[index] = True
                kept += 1
                break
    for index in range(len(out) - 1, -1, -1):
        if kept >= PUBLIC_STAGE_LIMIT:
            break
        if not keep[index]:
            keep[index] = True
            kept += 1
    return [item for index, item in enumerate(out) if keep[index]][:PUBLIC_STAGE_LIMIT]


def _last_stage_outcome(raw: str, name: str) -> str:
    try:
        values = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return ""
    if not isinstance(values, list):
        return ""
    for value in reversed(values):
        if isinstance(value, dict) and value.get("name") == name:
            return str(value.get("outcome", ""))
    return ""


def _progress_detail(operation: Any) -> str:
    if operation.state == catalog.OPERATION_QUEUED:
        return "Easley queued this operation. Poll again after the recommended delay."
    stage = _public_stage_name(operation.stage)
    if stage == "capacity":
        if _last_stage_outcome(operation.stages, "capacity") == "completed":
            return "Easley acquired build capacity and is starting the build. Poll again after the recommended delay."
        return "Easley is waiting for build capacity. Poll again after the recommended delay."
    if stage == "build":
        return "Easley is building this release. Poll again after the recommended delay."
    if stage == "deploy":
        return "Easley is releasing this build. Poll again after the recommended delay."
    if stage == "verify":
        return "Easley is verifying this release. Poll again after the recommended delay."
    if stage in ("start", "starting"):
        return "Easley is starting this app. Poll again after the recommended delay."
    if stage == "stopping":
        return "Easley is stopping this app. Poll again after the recommended delay."
    if stage == "destroying":
        return "Easley is removing this app. Poll again after the recommended delay."
    if stage in ("validate", "configure", "package"):
        return "Easley is preparing this release. Poll again after the recommended delay."
    if stage == "activate":
        return "Easley is activating this release. Poll again after the recommended delay."
    return "Easley is working on this operation. Poll again after the recommended delay."


def _failure_detail(operation: Any, stages: list[dict[str, Any]]) -> str:
    if operation.detail in _SAFE_FAILURES:
        return operation.detail
    stage = next(
        (step["name"] for step in reversed(stages) if step["outcome"] == "failed"),
        _public_stage_name(operation.stage),
    )
    if stage == "build":
        return "Easley could not build this release."
    summary = {
        "start": "Easley could not start this release.",
        "verify": "Easley could not verify that this release is ready.",
        "configure": "Easley could not prepare this release.",
        "package": "Easley could not prepare this release.",
        "validate": "Easley could not prepare this release.",
        "activate": "Easley could not prepare this release.",
    }.get(stage, "Easley could not deploy this release.")
    return summary + " Contact your workspace operator for help."


def _operation_detail(operation: Any, stages: list[dict[str, Any]]) -> str:
    if operation.state == catalog.OPERATION_FAILED:
        return _failure_detail(operation, stages)
    if operation.state == catalog.OPERATION_SKIPPED:
        return _SAFE_SKIPPED.get(
            operation.detail,
            "Easley skipped this operation because the app changed. Poll the app for its current state.",
        )
    if operation.state == catalog.OPERATION_CANCELLED:
        return "Easley cancelled this operation."
    if operation.state in (catalog.OPERATION_QUEUED, catalog.OPERATION_RUNNING):
        return _progress_detail(operation)
    return ""


def _operation_view(operation: Any) -> dict[str, Any]:
    stages = _public_stages(operation.stages, operation)
    if (
        operation.state in _TERMINAL_OPERATIONS
        and stages
    ):
        finished_at = operation.finished_at or operation.updated_at
        outcome = "completed" if operation.state == catalog.OPERATION_COMPLETED else "failed"
        for stage in stages:
            if stage["outcome"] != "running":
                continue
            stage["outcome"] = outcome
            if finished_at:
                stage["finished_at"] = _api_time(finished_at)
                if stage["duration_ms"] == 0:
                    started = _parse_time(stage["started_at"])
                    finished = _parse_time(finished_at)
                    if started and finished and finished > started:
                        stage["duration_ms"] = min(
                            int((finished - started).total_seconds() * 1000),
                            _MAX_STAGE_MS,
                        )
    out: dict[str, Any] = {
        "id": operation.id,
        "app_id": operation.app_id,
        "kind": operation.kind,
        "state": operation.state,
        "created_at": _api_time(operation.created_at),
    }
    if operation.stage in _PUBLIC_OPERATION_STAGES:
        out["stage"] = operation.stage
    if operation.state not in _TERMINAL_OPERATIONS:
        out["poll_after_ms"] = POLL_AFTER_MS
        current = _public_stage_name(operation.stage)
        if current:
            for stage in reversed(stages):
                if stage["name"] == current and stage["outcome"] == "running":
                    out["stage_started_at"] = stage["started_at"]
                    break
    if stages:
        out["stages"] = stages
    if operation.source_version:
        out["source_version"] = operation.source_version
    if operation.control_revision:
        out["control_revision"] = operation.control_revision
    detail = _operation_detail(operation, stages)
    if detail:
        out["detail"] = detail
    if operation.updated_at:
        out["updated_at"] = _api_time(operation.updated_at)
    if operation.started_at:
        out["started_at"] = _api_time(operation.started_at)
    if operation.finished_at:
        out["finished_at"] = _api_time(operation.finished_at)
    return out


def _app_view(session, config: Config, actor: catalog.Actor, app: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    domains = _app_domains(session, config, app, now)
    native = _native_url(config, app.origin)
    busy = app.state in _BUSY_STATES
    deleting = app.desired == catalog.DESIRED_DELETED or app.deleted_at is not None
    deleted = app.deleted_at is not None
    manage = (
        actor.can_manage
        and actor.user_id != 0
        and actor.workspace_id == app.workspace_id
        and app.creator_id == actor.user_id
        and not deleted
    )
    availability = _availability(app)
    public = bool(app.public)
    team_editing = bool(app.team_editing)
    can_edit = (
        not deleted
        and not deleting
        and actor.user_id != 0
        and actor.workspace_id == app.workspace_id
        and actor.can_manage
        and (app.creator_id == actor.user_id or team_editing)
    )
    view: dict[str, Any] = {
        "app_id": app.id,
        "name": app.name,
        "url": native,
        "preferred_url": _preferred_url(domains, native),
        "domains": domains,
        "status": "empty"
        if app.current_version == 0 and not deleting and app.desired == catalog.DESIRED_RUNNING
        else app.state,
        "desired": app.desired,
        "availability": "pending"
        if app.current_version == 0 and not deleting and app.desired == catalog.DESIRED_RUNNING
        else availability,
        "public": public,
        "source_version": app.current_version,
        "active_version": app.active_version,
        "control_revision": app.control_revision,
        "created_at": _api_time(app.created_at),
        "updated_at": _api_time(app.updated_at),
        "busy": busy,
        "can_manage": manage,
        "can_start": manage
        and app.current_version > 0
        and not busy
        and not deleting
        and availability != "running"
        and not catalog.start_blocked_by_deployment(session, app),
        "can_stop": manage
        and not busy
        and not deleting
        and availability == "running"
        and app.desired == catalog.DESIRED_RUNNING
        and app.state != catalog.STATE_STOPPED,
        "can_delete": manage and not busy and not deleted and (not deleting or app.state == catalog.STATE_FAILED),
        "can_change_visibility": manage and not busy and not deleting,
        "team_editing": team_editing,
        "can_edit": can_edit,
        "can_change_team_editing": manage and not busy and not deleting,
    }
    if app.digest:
        view["source_digest"] = app.digest
    operation = _latest_operation(session, app)
    if operation is not None and operation.kind != catalog.OPERATION_CREATE:
        view["operation"] = _operation_view(operation)
    return view


def _created_view(config: Config, result: catalog.CreateAppResult) -> dict[str, Any]:
    app = result.app
    operation = result.operation
    native = _native_url(config, app.origin)
    return {
        "app_id": app.id,
        "name": app.name,
        "url": native,
        "preferred_url": native,
        "domains": [],
        "status": "empty",
        "desired": catalog.DESIRED_RUNNING,
        "availability": "pending",
        "public": False,
        "source_version": 0,
        "active_version": 0,
        "control_revision": 0,
        "created_at": _api_time(operation.created_at),
        "updated_at": _api_time(operation.created_at),
        "busy": False,
        "can_manage": True,
        "can_start": False,
        "can_stop": False,
        "can_delete": True,
        "can_change_visibility": True,
        "team_editing": False,
        "can_edit": False,
        "can_change_team_editing": False,
    }


# ---------------------------------------------------------------------------
# Catalog gaps
# ---------------------------------------------------------------------------


def _authorize_evidence(session, actor: catalog.Actor, app_id: str) -> models.App:
    row = session.get(models.App, app_id) if app_id else None
    if row is None:
        raise catalog.AppNotFound("That app was not found.")
    if actor.workspace_id == 0 or actor.user_id == 0 or row.workspace_id != actor.workspace_id:
        raise catalog.AppNotFound("That app was not found.")
    if not actor.can_read and not actor.can_manage:
        raise catalog.NotCreator("You do not have access to that app.")
    catalog.check_user_workspace(session, actor.user_id, actor.workspace_id)
    return row


def _list_apps(
    session: Session, actor: catalog.Actor, after: str, limit: int
) -> tuple[list[models.App], str]:
    if (not actor.can_read and not actor.can_manage) or actor.user_id == 0 or actor.workspace_id == 0:
        raise catalog.NotCreator("You do not have access to this workspace.")
    catalog.check_user_workspace(session, actor.user_id, actor.workspace_id)
    rows = list(session.scalars(
        select(models.App)
        .where(
            models.App.workspace_id == actor.workspace_id,
            models.App.deleted_at.is_(None),
            models.App.id > after,
        )
        .order_by(models.App.id)
        .limit(limit + 1)
    ))
    more = len(rows) > limit
    if more:
        rows = rows[:limit]
    cursor = rows[-1].id if more and rows else ""
    return rows, cursor


# ---------------------------------------------------------------------------
# Source, submission and use projections
# ---------------------------------------------------------------------------


def _submission_actor(actor: catalog.Actor) -> SubmissionActor:
    return SubmissionActor(
        actor.workspace_id, actor.user_id, actor.can_manage, actor.operator,
        audit_source=actor.audit_source,
    )


def _limits_view(limits: Any) -> dict[str, int]:
    values = limits.as_dict() if hasattr(limits, "as_dict") else dict(limits or {})
    names = (
        "transfer_bytes",
        "read_bytes",
        "metadata_items",
        "tool_input_bytes",
        "tool_result_bytes",
        "staging_bytes",
        "staging_inodes",
        "max_mutations",
        "max_active_operations",
    )
    return {name: int(values.get(name, 0) or 0) for name in names}


def _begin_view(result: Any) -> dict[str, Any]:
    return {
        "submission_id": result.operation_id,
        "app_id": result.app_id,
        "mode": result.mode,
        "base_version": result.base_version,
        "submission_revision": result.revision,
        "state": result.state,
        "expires_at": _api_time(result.expires_at),
        "server_time": _api_time(result.server_time),
        "replayed": bool(result.replayed),
        "limits": _limits_view(result.limits),
    }


def _file_entry(value: Any) -> dict[str, Any]:
    return {
        "path": str(value.get("path", "")),
        "size": int(value.get("size", 0) or 0),
        "sha256": str(value.get("sha256", "")),
    }


def _upload_entry(value: Any) -> dict[str, Any]:
    out = {
        "upload_id": str(value.get("upload_id", "")),
        "path": str(value.get("path", "")),
        "offset": int(value.get("offset", 0) or 0),
    }
    if value.get("expected_size") is not None:
        out["expected_size"] = int(value["expected_size"])
    return out


def _inspection_view(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "submission_id": str(raw.get("submission_id", "")),
        "app_id": str(raw.get("app_id", "")),
        "mode": str(raw.get("mode", "")),
        "state": str(raw.get("state", "")),
        "submission_revision": int(raw.get("submission_revision", 0) or 0),
        "base_version": int(raw.get("base_version", 0) or 0),
        "expires_at": _api_time(raw.get("expires_at")),
        "server_time": _api_time(raw.get("server_time")),
        "complete": bool(raw.get("complete")),
        "items_total": int(raw.get("items_total", 0) or 0),
        "limits": _limits_view(raw.get("limits")),
    }
    files = raw.get("files")
    if isinstance(files, list) and files:
        out["files"] = [_file_entry(item) for item in files if isinstance(item, dict)]
    uploads = raw.get("uploads")
    if isinstance(uploads, list) and uploads:
        out["uploads"] = [_upload_entry(item) for item in uploads if isinstance(item, dict)]
    declarations = raw.get("declarations")
    if isinstance(declarations, list) and declarations:
        out["declarations"] = [
            {"path": str(item.get("path", ""))}
            for item in declarations
            if isinstance(item, dict)
        ]
    diagnostics = raw.get("diagnostics")
    if isinstance(diagnostics, dict):
        out["diagnostics"] = _diagnostics_view(diagnostics)
    validation = raw.get("validation")
    if isinstance(validation, dict):
        out["validation"] = _validation_view(validation)
    receipt = raw.get("receipt")
    if isinstance(receipt, dict):
        out["receipt"] = _receipt_view(receipt)
    for name in ("next_cursor", "limit_hit", "metadata_unavailable"):
        value = raw.get(name)
        if value:
            out[name] = bool(value) if name != "next_cursor" else str(value)
    # Inspection pages always report completeness, including empty sections.
    out["complete"] = bool(raw.get("complete", True))
    return out


def _diagnostics_view(raw: dict[str, Any]) -> dict[str, Any]:
    names = (
        "transfer_completeness",
        "original_file_integrity",
        "app_preservation",
        "pending_uploads",
        "declarations",
        "occupied_bytes",
        "reserved_bytes",
        "payload_cleanup",
        "validation_total",
        "validation_complete",
    )
    out = {name: raw[name] for name in names if name in raw}
    if "validation_success" in raw:
        out["validation_success"] = bool(raw["validation_success"])
    return out


def _validation_view(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "submission_id": str(raw.get("submission_id", "")),
        "submission_revision": int(raw.get("submission_revision", 0) or 0),
        "success": bool(raw.get("success")),
        "issues": list(raw.get("issues") or []),
        "items_total": int(raw.get("items_total", 0) or 0),
        "complete": bool(raw.get("complete", True)),
        "transfer_completeness": raw.get("transfer_completeness") or {},
        "original_file_integrity": raw.get("original_file_integrity") or {},
        "app_preservation": raw.get("app_preservation") or {},
    }
    if raw.get("next_cursor"):
        out["next_cursor"] = str(raw["next_cursor"])
    return out


def _receipt_view(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "method": str(raw.get("method", "")),
        "success": bool(raw.get("success")),
        "submission_revision": int(raw.get("submission_revision", 0) or 0),
        "created_at": _api_time(raw.get("created_at")),
        "items_total": int(raw.get("items_total", 0) or 0),
        "complete": bool(raw.get("complete", True)),
        "transfer_completeness": raw.get("transfer_completeness") or {},
        "original_file_integrity": raw.get("original_file_integrity") or {},
        "app_preservation": raw.get("app_preservation") or {},
    }
    for name in ("error_code", "next_cursor"):
        if raw.get(name):
            out[name] = str(raw[name])
    if isinstance(raw.get("results"), list):
        out["results"] = [item for item in raw["results"] if isinstance(item, dict)]
    for name in (
        "version",
        "app_id",
        "editable_digest",
        "deployment_requested",
        "deployment_operation_id",
    ):
        if name in raw:
            out[name] = raw[name]
    return out


def _write_view(result: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "submission_id": result.operation_id,
        "submission_revision": result.revision,
        "state": result.state,
        "results": [change.as_dict() for change in result.results],
        "items_total": result.items_total,
        "results_complete": bool(result.results_complete),
        "replayed": bool(result.replayed),
    }
    if result.next_cursor:
        out["next_cursor"] = result.next_cursor
    if result.receipt_selector is not None:
        out["receipt_selector"] = result.receipt_selector.as_dict()
    return out


def _cancel_view(result: Any) -> dict[str, Any]:
    return {
        "submission_id": result.operation_id,
        "state": result.state,
        "submission_revision": result.revision,
        "replayed": bool(result.replayed),
    }


def _current_revision(
    submissions: Any, actor: catalog.Actor, operation_id: str, result: Any
) -> int:
    if not result.replayed:
        return result.revision
    try:
        raw = submissions.inspect(_submission_actor(actor), operation_id)
    except Exception:  # noqa: BLE001 - the acknowledged revision stands
        return result.revision
    return max(0, int(raw.get("submission_revision", 0) or 0))


def _publish_response(
    request: Request,
    caller: _Caller,
    result: Any,
    request_id: str,
):
    config: Config = request.app.state.config
    app = catalog.get_app(request.app.state.database, caller.actor, result.app_id)
    with request.app.state.database.read() as session:
        view = _app_view(session, config, caller.actor, app)
    body: dict[str, Any] = {
        "submission_id": result.operation_id,
        "app_id": result.app_id,
        "version": result.version,
        "replayed": bool(result.replayed),
        "source_outcome": result.source_outcome,
        "deployment_requested": bool(result.deployment_requested),
        "app": view,
    }
    headers = None
    status = 200
    if result.deployment_requested:
        status = 202
    if result.deployment_operation_id:
        body["deployment_operation_id"] = result.deployment_operation_id
        headers = {
            "Location": "/api/v1/apps/"
            + result.app_id
            + "/operations/"
            + str(result.deployment_operation_id)
        }
    return body, status, headers


def _source_inventory(
    request: Request, caller: _Caller, payload, request_id: str
):
    query = request.query_params
    limit = _page_limit(query.get("limit", ""))
    expected = _query_nonnegative(query.get("version", ""), "version")
    view = request.app.state.hosting.history.current_editable(
        caller.actor, request.path_params["app_id"]
    )
    if expected != 0 and expected != view.version:
        raise _APIError(
            409,
            "source_changed",
            "The app source changed; read the current version.",
        )
    files = [
        {
            "path": item.path,
            "size": len(item.content),
            "sha256": hashlib.sha256(item.content).hexdigest(),
        }
        for item in view.files
    ]
    start = 0
    raw_cursor = query.get("cursor", "")
    if raw_cursor:
        start = _source_cursor(raw_cursor, view.version, view.digest, len(files))
    page = files[start:start + limit]
    complete = start + len(page) >= len(files)
    out: dict[str, Any] = {
        "app_id": view.app_id,
        "version": view.version,
        "editable_digest": view.digest,
        "files": page,
        "complete": complete,
        "items_total": len(files),
    }
    if not complete:
        out["limit_hit"] = True
        out["next_cursor"] = _source_cursor_value(
            view.version, view.digest, start + len(page)
        )
    return out, 200, None


def _source_cursor_value(version: int, digest: str, offset: int) -> str:
    payload = json.dumps(
        {"version": version, "digest": digest, "offset": offset},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _source_cursor(raw: str, version: int, digest: str, total: int) -> int:
    if len(raw) > CURSOR_MAX:
        raise _APIError(409, "source_changed", "The app source changed; start a new inventory page.")
    try:
        decoded = json.loads(
            base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
        )
    except (ValueError, UnicodeError):
        raise _APIError(409, "source_changed", "The app source changed; start a new inventory page.") from None
    if not isinstance(decoded, dict):
        raise _APIError(409, "source_changed", "The app source changed; start a new inventory page.")
    try:
        cursor_version = int(decoded.get("version", -1))
    except (TypeError, ValueError):
        cursor_version = -1
    offset = decoded.get("offset")
    if (
        cursor_version != version
        or str(decoded.get("digest", "")) != digest
        or isinstance(offset, bool)
        or not isinstance(offset, int)
        or not 0 <= offset <= total
    ):
        raise _APIError(409, "source_changed", "The app source changed; start a new inventory page.")
    return offset


def _query_nonnegative(raw: str, name: str) -> int:
    if raw == "":
        return 0
    if _INTEGER.fullmatch(raw) is None:
        raise _APIError(400, "invalid_request", f"{name} must be a nonnegative integer.")
    try:
        value = int(raw)
    except ValueError:
        raise _APIError(400, "invalid_request", f"{name} must be a nonnegative integer.") from None
    if value < 0:
        raise _APIError(400, "invalid_request", f"{name} must be a nonnegative integer.")
    return value


def _source_file(
    request: Request, caller: _Caller, payload, request_id: str
):
    config: Config = request.app.state.config
    query = request.query_params
    path = query.get("path", "")
    if not path:
        raise _APIError(400, "invalid_request", "path is required.")
    expected = _query_nonnegative(query.get("version", ""), "version")
    offset = _query_nonnegative(query.get("offset", ""), "offset")
    max_bytes = _query_nonnegative(query.get("max_bytes", ""), "max_bytes")
    encoding = query.get("encoding", "")
    stored_sha256 = query.get("stored_sha256", "")
    view = request.app.state.hosting.history.current_editable(
        caller.actor, request.path_params["app_id"]
    )
    if expected != 0 and expected != view.version:
        raise _APIError(
            409,
            "source_changed",
            "The app source changed; read the current version.",
        )
    found = next((item for item in view.files if item.path == path), None)
    if found is None:
        raise _APIError(404, "file_not_found", "That file was not found in the current source.")
    chunk = _source_range(
        config, found.content, offset, max_bytes, encoding, stored_sha256
    )
    return chunk, 200, None


def _source_range(
    config: Config,
    stored: bytes,
    offset: int,
    max_bytes: int,
    encoding: str,
    expected_sha: str,
) -> dict[str, Any]:
    size = len(stored)
    digest = hashlib.sha256(stored).hexdigest()
    if offset < 0 or offset > size:
        raise _APIError(400, "invalid_request", "Offset must be within the file.")
    if encoding == "":
        try:
            stored.decode("utf-8")
            encoding = "utf8"
        except UnicodeDecodeError:
            encoding = "base64"
    if encoding not in ("utf8", "base64"):
        raise _APIError(400, "invalid_request", "Encoding must be utf8 or base64.")
    if encoding == "utf8":
        try:
            stored.decode("utf-8")
        except UnicodeDecodeError:
            raise _APIError(400, "invalid_request", "That file is not valid UTF-8; read it with base64 encoding.") from None
    if offset > 0 and not expected_sha:
        raise _APIError(400, "invalid_request", "A continuation read requires stored_sha256 from the previous reply.")
    if offset > 0 and expected_sha != digest:
        raise _APIError(409, "source_changed", "The source changed; start a new read.")
    if max_bytes <= 0:
        raise _APIError(400, "invalid_request", "max_bytes must be positive.")
    limit = min(max_bytes, config.source_submission.read_bytes)
    if encoding == "utf8":
        limit = max(limit, MIN_SOURCE_READ_PROGRESS)
    else:
        limit = max(limit, 1)
    if offset == size:
        return {
            "encoding": encoding,
            "content": "",
            "offset": offset,
            "next_offset": offset,
            "eof": True,
            "stored_size": size,
            "stored_sha256": digest,
            "effective_limit": limit,
        }
    if encoding == "utf8" and not _utf8_boundary(stored, offset):
        raise _APIError(400, "invalid_request", "Offset is inside a UTF-8 character; use a character boundary.")
    end = min(size, offset + limit)
    if encoding == "utf8":
        while end > offset and end < size and not _utf8_boundary(stored, end):
            end -= 1
    window = stored[offset:end]
    content = (
        base64.b64encode(window).decode("ascii")
        if encoding == "base64"
        else window.decode("utf-8")
    )
    out = {
        "encoding": encoding,
        "content": content,
        "offset": offset,
        "next_offset": end,
        "eof": end == size,
        "stored_size": size,
        "stored_sha256": digest,
        "effective_limit": limit,
    }
    if len(json.dumps(out)) > config.source_submission.tool_result_bytes:
        raise _APIError(413, "limit_exceeded", _MESSAGES["limit_exceeded"])
    return out


def _utf8_boundary(data: bytes, offset: int) -> bool:
    if offset <= 0 or offset >= len(data):
        return True
    return (data[offset] & 0xC0) != 0x80


def _operations(request: Request, caller: _Caller, payload, request_id: str):
    query = request.query_params
    for name, _ in query.multi_items():
        if name not in ("before_operation_id", "limit"):
            raise _APIError(400, "invalid_request", f"Unknown query parameter {name}.")
        if len(query.getlist(name)) != 1:
            raise _APIError(400, "invalid_request", f"{name} must appear once.")
    before = _query_nonnegative(query.get("before_operation_id", ""), "before_operation_id")
    if "before_operation_id" in query and not 1 <= before <= _SQLITE_INT_MAX:
        raise _APIError(
            400, "invalid_request", "before_operation_id must be a valid operation ID.",
        )
    raw_limit = query.get("limit", "")
    if "limit" in query and not raw_limit:
        raise _APIError(400, "invalid_request", f"limit must be an integer between 1 and {PAGE_MAX}.")
    limit = _page_limit(raw_limit)
    app_id = request.path_params["app_id"]
    with request.app.state.database.read() as session:
        _authorize_evidence(session, caller.actor, app_id)
        statement = select(models.AppOperation).where(
            models.AppOperation.app_id == app_id
        )
        if before:
            statement = statement.where(models.AppOperation.id < before)
        rows = list(session.scalars(
            statement.order_by(models.AppOperation.id.desc()).limit(limit + 1)
        ))
    out: dict[str, Any] = {
        "app_id": app_id,
        "operations": [_operation_view(row) for row in rows[:limit]],
    }
    if len(rows) > limit:
        out["next_before_operation_id"] = rows[limit - 1].id
    return out, 200, None


def _history(request: Request, caller: _Caller, payload, request_id: str):
    query = request.query_params
    for name, _ in query.multi_items():
        if name not in ("before_version", "limit"):
            raise _APIError(400, "invalid_request", f"Unknown query parameter {name}.")
        if len(query.getlist(name)) != 1:
            raise _APIError(400, "invalid_request", f"{name} must appear once.")
    before = 0
    if "before_version" in query:
        raw = query.get("before_version", "")
        if _INTEGER.fullmatch(raw) is None or int(raw) <= 0:
            raise _APIError(400, "invalid_request", "before_version must be a positive integer.")
        before = int(raw)
    limit = PAGE_DEFAULT
    if "limit" in query:
        if query.get("limit", "") == "":
            raise _APIError(
                400,
                "invalid_request",
                f"limit must be an integer between 1 and {PAGE_MAX}.",
            )
        limit = _page_limit(query.get("limit", ""))
    page = request.app.state.hosting.history.history(
        caller.actor,
        request.path_params["app_id"],
        before_version=before,
        limit=limit,
    )
    return page.as_dict(), 200, None


def _staged_file(request: Request, caller: _Caller, payload, request_id: str):
    query = request.query_params
    for name, _ in query.multi_items():
        if name not in ("revision", "path", "offset", "max_bytes", "encoding", "stored_sha256"):
            raise _APIError(400, "invalid_request", "Unknown staged-file query parameter.")
        if len(query.getlist(name)) != 1:
            raise _APIError(400, "invalid_request", f"{name} must appear once.")
    path = query.get("path", "")
    if not path:
        raise _APIError(400, "invalid_request", "path is required.")
    raw_revision = query.get("revision", "")
    if raw_revision == "":
        raise _APIError(400, "invalid_request", "revision is required.")
    revision = _query_nonnegative(raw_revision, "revision")
    offset = _query_nonnegative(query.get("offset", ""), "offset")
    raw_max_bytes = query.get("max_bytes", "")
    max_bytes = None
    if raw_max_bytes != "":
        max_bytes = _query_nonnegative(raw_max_bytes, "max_bytes")
    result = request.app.state.hosting.submissions.read_staged(
        _submission_actor(caller.actor),
        request.path_params["submission_id"],
        revision,
        path,
        offset=offset,
        max_bytes=max_bytes,
        encoding=query.get("encoding", ""),
        stored_sha256=query.get("stored_sha256", ""),
    )
    return {
        "submission_id": result.operation_id,
        "submission_revision": result.revision,
        "source_scope": "staged",
        "file": result.file.as_dict(),
        "pending": bool(result.pending),
    }, 200, None


def _restore(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"version", "base_version", "request_id", "request_created_at"})
    version = _integer(payload, "version")
    base_version = _integer(payload, "base_version")
    if version is None or base_version is None:
        raise _APIError(400, "invalid_request", "version and base_version are required.")
    if version <= 0:
        raise _APIError(400, "invalid_request", "version must be a positive integer.")
    if base_version < 0:
        raise _APIError(400, "invalid_request", "base_version must be a nonnegative integer.")
    created_at = _timestamp_text(payload)
    result = request.app.state.hosting.restore(
        caller.actor,
        request.path_params["app_id"],
        version,
        base_version,
        _request_id_field(payload),
        created_at,
    )
    return _publish_response(request, caller, result, request_id)


def _access(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, set())
    config: Config = request.app.state.config
    app_id = request.path_params["app_id"]
    view = inspection.get_for_use(request.app.state.database, caller.actor, app_id)
    key, row = handoff.create_app_key(
        request.app.state.database,
        app_id=app_id,
        workspace_id=caller.actor.workspace_id,
        user_id=caller.actor.user_id,
        token_id=caller.token_id,
        audit_source=caller.actor.audit_source,
    )
    return (
        {
            "app_id": app_id,
            "url": _native_url(config, view.origin),
            "header_name": inspection.HEADER_NAME,
            "key": key,
            "expires_at": _api_time(row.expires_at),
        },
        200,
        None,
    )


def _request_app(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"method", "path", "headers", "body", "encoding"})
    method = _string(payload, "method")
    path = _string(payload, "path", "/")
    body = _string(payload, "body")
    encoding = _string(payload, "encoding")
    headers: dict[str, str] | None = None
    if "headers" in payload:
        raw = payload["headers"]
        if not isinstance(raw, dict) or any(
            not isinstance(name, str) or not isinstance(value, str)
            for name, value in raw.items()
        ):
            raise _invalid_body()
        headers = dict(raw)
    config: Config = request.app.state.config
    app_id = request.path_params["app_id"]
    use = inspection.get_for_use(request.app.state.database, caller.actor, app_id)
    response = inspection.request_app(
        request.app.state.database,
        caller.actor,
        app_id,
        inspection.Request(
            method=method,
            path=path,
            headers=headers,
            body=body,
            encoding=encoding,
        ),
        public_url=_native_url(config, use.origin),
        activity=getattr(request.app.state, "activity", None),
        activity_auth=AUTH_API,
    )
    return response.to_dict(), 200, None


# ---------------------------------------------------------------------------
# Endpoint implementations
# ---------------------------------------------------------------------------


def _capabilities(request: Request, caller: _Caller, payload, request_id: str):
    config: Config = request.app.state.config
    limits = config.source_submission
    chunk = MAX_FILE_BYTES
    if limits.transfer_bytes > 0 and limits.transfer_bytes < chunk:
        chunk = limits.transfer_bytes
    if limits.tool_input_bytes > 0:
        wire = (limits.tool_input_bytes - CHUNK_JSON_OVERHEAD) * 3 // 4
        if wire < chunk:
            chunk = wire
    chunk = max(0, chunk)
    return (
        {
            "api_version": API_VERSION,
            "audience": config.api_resource,
            "scopes": list(_SCOPES),
            "features": {
                "operation_history": True,
                "staged_file_reads": True,
            },
            "source": {
                "dockerfile": DOCKERFILE_PATH,
                "dockerignore": DOCKERIGNORE_PATH,
                "required": True,
            },
            "oauth": {
                "issuer": config.base_url,
                "resource_metadata": config.base_url
                + "/.well-known/oauth-protected-resource/api",
                "authorization_server_metadata": config.base_url
                + "/.well-known/oauth-authorization-server",
                "registration_endpoint": config.base_url + "/oauth/register",
                "response_type": "code",
                "pkce": "S256",
            },
            "limits": {
                "transfer_bytes": limits.transfer_bytes,
                "read_bytes": limits.read_bytes,
                "metadata_items": limits.metadata_items,
                "max_mutations": limits.max_mutations,
                "max_active_operations": limits.max_active_operations,
                "staging_bytes": limits.staging_bytes,
                "staging_inodes": limits.staging_inodes,
                "max_upload_chunk_bytes": chunk,
                "max_files": MAX_FILES,
                "max_file_bytes": MAX_FILE_BYTES,
                "max_total_bytes": MAX_TOTAL_BYTES,
            },
        },
        200,
        None,
    )


def _page_limit(raw: str) -> int:
    if raw == "":
        return PAGE_DEFAULT
    if _INTEGER.fullmatch(raw) is None:
        raise _APIError(400, "invalid_request", f"limit must be an integer between 1 and {PAGE_MAX}")
    try:
        value = int(raw)
    except ValueError:
        raise _APIError(400, "invalid_request", f"limit must be an integer between 1 and {PAGE_MAX}") from None
    if value < 1 or value > PAGE_MAX:
        raise _APIError(400, "invalid_request", f"limit must be an integer between 1 and {PAGE_MAX}")
    return value


def _cursor_shape(raw: str) -> bool:
    return len(raw) <= CURSOR_MAX and all(0x20 <= ord(char) <= 0x7E for char in raw)


def _decode_cursor(raw: str) -> str:
    if raw == "":
        return ""
    if _CURSOR_TOKEN.fullmatch(raw):
        try:
            decoded = base64.urlsafe_b64decode(
                raw + "=" * (-len(raw) % 4)
            ).decode("ascii")
        except (ValueError, UnicodeError):
            decoded = ""
        if _APP_ID.fullmatch(decoded):
            return decoded
    raise _APIError(400, "invalid_request", "That app cursor is invalid.")


def _list(request: Request, caller: _Caller, payload, request_id: str):
    config: Config = request.app.state.config
    limit = _page_limit(request.query_params.get("limit", ""))
    cursor = request.query_params.get("cursor", "")
    if not _cursor_shape(cursor):
        raise _APIError(400, "invalid_cursor", "The cursor is not valid.")
    after = _decode_cursor(cursor)
    database = request.app.state.database
    with database.read() as session:
        rows, next_cursor = _list_apps(session, caller.actor, after, limit)
        apps = [_app_view(session, config, caller.actor, row) for row in rows]
    summary = catalog.workspace_summary(
        database, caller.actor, default_app_limit=config.workspace_app_limit,
    )
    out: dict[str, Any] = {
        "apps": apps,
        "workspace": {
            "plan": summary.plan,
            "app_quota": {
                "limit": summary.app_quota.limit,
                "used": summary.app_quota.used,
                "remaining": summary.app_quota.remaining,
            },
        },
    }
    if next_cursor:
        out["next_cursor"] = base64.urlsafe_b64encode(next_cursor.encode("ascii")).decode("ascii").rstrip("=")
    return out, 200, None


def _create(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"name", "request_id", "request_created_at"})
    name = _string(payload, "name")
    created_at = _timestamp_text(payload)
    config: Config = request.app.state.config
    result = catalog.create_app(
        request.app.state.database,
        caller.actor,
        name,
        _request_id_field(payload),
        created_at,
        default_app_limit=config.workspace_app_limit,
    )
    return (
        _created_view(config, result),
        201,
        {"Location": "/api/v1/apps/" + result.app.id},
    )


def _get(request: Request, caller: _Caller, payload, request_id: str):
    config: Config = request.app.state.config
    app = catalog.get_app(
        request.app.state.database, caller.actor, request.path_params["app_id"]
    )
    with request.app.state.database.read() as session:
        view = _app_view(session, config, caller.actor, app)
    return view, 200, None


def _visibility(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"public", "expected_revision"})
    public = _bool(payload, "public")
    revision = _integer(payload, "expected_revision")
    if public is None or revision is None:
        raise _APIError(400, "invalid_request", "public and expected_revision are required.")
    app = catalog.set_visibility(
        request.app.state.database,
        caller.actor,
        request.path_params["app_id"],
        revision,
        public,
    )
    config: Config = request.app.state.config
    with request.app.state.database.read() as session:
        return _app_view(session, config, caller.actor, app), 200, None


def _team_editing(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"control_revision", "enabled"})
    revision = _integer(payload, "control_revision")
    enabled = _bool(payload, "enabled")
    if revision is None or enabled is None:
        raise _APIError(400, "invalid_request", "control_revision and enabled are required.")
    if revision < 0:
        raise _APIError(400, "invalid_request", "control_revision must be a nonnegative integer.")
    app = catalog.set_team_editing(
        request.app.state.database,
        caller.actor,
        request.path_params["app_id"],
        revision,
        enabled,
    )
    config: Config = request.app.state.config
    with request.app.state.database.read() as session:
        return _app_view(session, config, caller.actor, app), 200, None


def _lifecycle(action: str):
    def handler(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
        _reject_unknown(payload, {"expected_revision", "request_id", "request_created_at"})
        expected = _integer(payload, "expected_revision")
        if expected is None:
            expected = 0
        created_at = _timestamp_text(payload)
        result = catalog.begin_lifecycle(
            request.app.state.database,
            caller.actor,
            request.path_params["app_id"],
            action,
            expected,
            _request_id_field(payload),
            created_at,
        )
        view = _operation_view(result.operation)
        return (
            view,
            202,
            {
                "Location": "/api/v1/apps/"
                + result.app.id
                + "/operations/"
                + str(result.operation.id)
            },
        )

    return handler


def _retry(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"expected_revision", "request_id", "request_created_at"})
    _integer(payload, "expected_revision")
    created_at = _timestamp_text(payload)
    operation = catalog.queue_retry(
        request.app.state.database,
        caller.actor,
        request.path_params["app_id"],
        _request_id_field(payload),
        created_at,
    )
    return (
        _operation_view(operation),
        202,
        {
            "Location": "/api/v1/apps/"
            + operation.app_id
            + "/operations/"
            + str(operation.id)
        },
    )


def _operation(request: Request, caller: _Caller, payload, request_id: str):
    raw_id = request.path_params["operation_id"]
    try:
        operation_id = int(raw_id)
    except ValueError:
        operation_id = 0
    if operation_id <= 0 or operation_id > _SQLITE_INT_MAX:
        raise _APIError(400, "invalid_request", "The operation ID is not valid.")
    app_id = request.path_params["app_id"]
    with request.app.state.database.read() as session:
        _authorize_evidence(session, caller.actor, app_id)
        operation = session.get(models.AppOperation, operation_id)
        if operation is None or operation.app_id != app_id:
            raise _APIError(404, "operation_not_found", "That operation was not found.")
        return _operation_view(operation), 200, None


def _begin_submission(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"mode", "base_version", "request_id", "request_created_at"})
    mode = _string(payload, "mode")
    base_version = _integer(payload, "base_version")
    if base_version is None:
        base_version = 0
    created_at = _timestamp_text(payload)
    result = request.app.state.hosting.begin(
        caller.actor,
        _begin_request(
            request.path_params["app_id"],
            mode,
            base_version,
            _request_id_field(payload),
            created_at,
        ),
    )
    return (
        _begin_view(result),
        201,
        {"Location": "/api/v1/submissions/" + result.operation_id},
    )


def _begin_request(app_id: str, mode: str, base_version: int, request_id: str, created_at):
    return BeginRequest(app_id, base_version, request_id, created_at, mode=mode)


def _inspect_submission(request: Request, caller: _Caller, payload, request_id: str):
    query = request.query_params
    limit = _query_nonnegative(query.get("limit", ""), "limit")
    raw = request.app.state.hosting.submissions.inspect(
        _submission_actor(caller.actor),
        request.path_params["submission_id"],
        section=query.get("section", ""),
        cursor=query.get("cursor", ""),
        limit=limit,
        receipt_method=query.get("receipt_method", ""),
        receipt_request_id=query.get("receipt_request_id", ""),
        receipt_cursor=query.get("receipt_cursor", ""),
    )
    return _inspection_view(raw), 200, None


def _write_submission(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"expected_revision", "request_id", "changes"})
    expected = _integer(payload, "expected_revision")
    if expected is None:
        raise _APIError(400, "invalid_request", "expected_revision is required.")
    change_request_id = _string(payload, "request_id")
    if not change_request_id:
        raise _APIError(400, "invalid_request", "request_id is required.")
    changes = payload.get("changes")
    if not isinstance(changes, list) or any(not isinstance(item, dict) for item in changes):
        raise _invalid_body()
    allowed_change = {
        "type",
        "path",
        "content",
        "encoding",
        "expected_size",
        "expected_sha256",
        "upload_id",
        "offset",
        "complete",
        "replacements",
    }
    for item in changes:
        _reject_unknown(item, allowed_change)
        replacements = item.get("replacements")
        if replacements is not None:
            if not isinstance(replacements, list) or any(
                not isinstance(pair, dict)
                or any(name not in ("old", "new") for name in pair)
                for pair in replacements
            ):
                raise _invalid_body()
    result = request.app.state.hosting.submissions.write(
        _submission_actor(caller.actor),
        _write_request(
            request.path_params["submission_id"], expected, change_request_id, changes
        ),
    )
    return _write_view(result), 200, None


def _write_request(operation_id: str, expected_revision: int, request_id: str, changes):
    return WriteRequest(operation_id, expected_revision, request_id, changes)


def _validate_submission(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"expected_revision", "request_id", "request_created_at"})
    expected = _integer(payload, "expected_revision")
    if expected is None:
        raise _APIError(400, "invalid_request", "expected_revision is required.")
    raw = request.app.state.hosting.submissions.validate(
        _submission_actor(caller.actor),
        request.path_params["submission_id"],
        expected,
    )
    return _validation_view(raw), 200, None


def _publish_submission(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"expected_revision", "request_id", "request_created_at"})
    expected = _integer(payload, "expected_revision")
    publish_request_id = _string(payload, "request_id")
    if expected is None or not publish_request_id:
        raise _APIError(
            400,
            "invalid_request",
            "expected_revision and request_id are required.",
        )
    result = request.app.state.hosting.publication.publish(
        _submission_actor(caller.actor),
        _publish_request(request.path_params["submission_id"], expected, publish_request_id),
    )
    return _publish_response(request, caller, result, request_id)


def _publish_request(operation_id: str, expected_revision: int, request_id: str):
    return PublishRequest(operation_id, expected_revision, request_id)


def _cancel_submission(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(payload, {"expected_revision", "request_id", "request_created_at"})
    expected = _integer(payload, "expected_revision")
    cancel_request_id = _string(payload, "request_id")
    if expected is None or not cancel_request_id:
        raise _APIError(
            400,
            "invalid_request",
            "expected_revision and request_id are required.",
        )
    result = request.app.state.hosting.submissions.cancel(
        _submission_actor(caller.actor),
        _cancel_request(request.path_params["submission_id"], expected, cancel_request_id),
    )
    return _cancel_view(result), 200, None


def _cancel_request(operation_id: str, expected_revision: int, request_id: str):
    return CancelRequest(operation_id, expected_revision, request_id)


def _open_upload(request: Request, caller: _Caller, payload: dict[str, Any], request_id: str):
    _reject_unknown(
        payload,
        {"path", "expected_size", "expected_sha256", "expected_revision", "request_id"},
    )
    path = _string(payload, "path")
    upload_request_id = _string(payload, "request_id")
    expected = _integer(payload, "expected_revision")
    if not path or not upload_request_id or expected is None:
        raise _APIError(
            400,
            "invalid_request",
            "path, expected_revision and request_id are required.",
        )
    change: dict[str, Any] = {"type": "open_file", "path": path}
    expected_size = _integer(payload, "expected_size")
    if expected_size is not None:
        change["expected_size"] = expected_size
    expected_sha = _string(payload, "expected_sha256")
    if expected_sha:
        change["expected_sha256"] = expected_sha
    submission_id = request.path_params["submission_id"]
    result = request.app.state.hosting.submissions.write(
        _submission_actor(caller.actor),
        _write_request(submission_id, expected, upload_request_id, [change]),
    )
    upload_id = ""
    for change_result in result.results:
        if change_result.type == "open_file" and change_result.upload_id:
            upload_id = change_result.upload_id
    if not upload_id:
        raise _APIError(409, "upload_incomplete", _MESSAGES["upload_incomplete"])
    revision = _current_revision(
        request.app.state.hosting.submissions, caller.actor, submission_id, result
    )
    return (
        {
            "submission_id": submission_id,
            "submission_revision": revision,
            "upload_id": upload_id,
            "path": path,
            "replayed": bool(result.replayed),
        },
        201,
        {"Location": f"/api/v1/submissions/{submission_id}/uploads/{upload_id}"},
    )


def _chunk_request_id(
    upload_id: str, offset: int, data: bytes, complete: bool, expected_revision: int
) -> str:
    marker = "c" if complete else "n"
    digest = hashlib.sha256(
        f"{upload_id}|{offset}|{marker}|{expected_revision}|".encode("utf-8") + data
    ).hexdigest()
    readable = f"{upload_id}.{offset}.{marker}.{digest}"
    return readable if len(readable) <= 128 else "chunk." + digest


async def _upload_endpoint(request: Request):
    request_id = _request_id()
    if request.method != "PUT":
        return _error(
            405,
            "method_not_allowed",
            "Use PUT for this endpoint.",
            request_id,
            allow="PUT",
        )
    try:
        caller = _authenticate(request, "manage")
        query = request.query_params
        if query.get("offset", "") == "" or query.get("expected_revision", "") == "":
            raise _APIError(400, "invalid_request", "offset and expected_revision are required.")
        offset = _query_nonnegative(query.get("offset", ""), "offset")
        revision = _query_nonnegative(
            query.get("expected_revision", ""), "expected_revision"
        )
        complete = query.get("complete") == "true"
        submission_id = request.path_params["submission_id"]
        upload_id = request.path_params["upload_id"]
        data = await _raw_body(request, MAX_FILE_BYTES)
        if not data and not complete:
            raise _APIError(
                400,
                "invalid_request",
                "An upload chunk must carry bytes or complete the file.",
            )
        result = request.app.state.hosting.submissions.write(
            _submission_actor(caller.actor),
            _write_request(
                submission_id,
                revision,
                _chunk_request_id(upload_id, offset, data, complete, revision),
                [{
                    "type": "write_chunk",
                    "upload_id": upload_id,
                    "offset": offset,
                    "content": base64.b64encode(data).decode("ascii"),
                    "encoding": "base64",
                    **({"complete": True} if complete else {}),
                }],
            ),
        )
        next_offset = offset
        size = 0
        sha256 = ""
        result_complete = complete
        if result.results:
            change = result.results[0]
            next_offset = change.next_offset
            size = change.size
            sha256 = change.sha256
            result_complete = change.complete
        current = _current_revision(
            request.app.state.hosting.submissions, caller.actor, submission_id, result
        )
        body: dict[str, Any] = {
            "submission_id": submission_id,
            "submission_revision": current,
            "upload_id": upload_id,
            "next_offset": next_offset,
            "complete": result_complete,
            "replayed": bool(result.replayed),
        }
        if size:
            body["size"] = size
        if sha256:
            body["sha256"] = sha256
        return _json(body, 200, request_id)
    except _APIError as error:
        return _error(
            error.status,
            error.code,
            error.message,
            request_id,
            retryable=error.retryable,
            challenge=error.challenge,
        )
    except Exception as error:  # noqa: BLE001 - boundary logs once and stays safe
        code = getattr(error, "code", None)
        if not (isinstance(code, str) and code in _STATUS):
            _LOG.exception("API upload failed")
        return _failure(error, request_id)


async def _raw_body(request: Request, limit: int) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise _APIError(
                413,
                "limit_exceeded",
                "That chunk exceeds the maximum source file size.",
            )
        body.extend(chunk)
    return bytes(body)


def _not_found(request: Request, caller: _Caller | None, payload, request_id: str):
    raise _APIError(404, "not_found", "No such API endpoint.")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def _failure(error: Exception, request_id: str) -> JSONResponse:
    code = getattr(error, "code", None)
    if isinstance(code, str) and code in _STATUS:
        status = _STATUS[code]
        if status >= 500:
            _LOG.error("API service failure: %s", code, exc_info=error)
            return _error(
                status,
                code,
                _MESSAGES.get(code, _MESSAGES["internal_error"]),
                request_id,
                retryable=bool(getattr(error, "retryable", True)),
            )
        message = (
            getattr(error, "message", "")
            or str(error)
            or _MESSAGES.get(code, _MESSAGES["internal_error"])
        )
        return _error(
            status,
            code,
            message,
            request_id,
            retryable=bool(getattr(error, "retryable", False)),
        )
    if isinstance(error, handoff.HandoffNotFound):
        return _error(404, "app_not_found", "That app was not found.", request_id)
    if isinstance(error, handoff.HandoffUnauthorized):
        return _error(
            403,
            "not_creator",
            "You do not have access to this app.",
            request_id,
        )
    if isinstance(error, handoff.HandoffInvalid):
        return _error(400, "invalid_request", "That request is not valid.", request_id)
    return _error(
        500,
        "internal_error",
        _MESSAGES["internal_error"],
        request_id,
        retryable=True,
    )


async def _endpoint(
    request: Request,
    handlers: dict[str, Any],
    needs: dict[str, str],
    body_limit: int = JSON_MAX,
):
    request_id = _request_id()
    method = request.method
    handler = handlers.get(method)
    if handler is None and method == "HEAD":
        method = "GET"
        handler = handlers.get(method)
    if handler is None:
        allowed = sorted(handlers)
        return _error(
            405,
            "method_not_allowed",
            "Use " + " or ".join(allowed) + " for this endpoint.",
            request_id,
            allow=", ".join(allowed),
        )
    try:
        caller = None
        payload = None
        if handler is not _not_found:
            caller = _authenticate(request, needs.get(method, "any"))
            if request.method in _BODY_METHODS:
                payload = await _json_body(request, body_limit)
        result = await run_in_threadpool(
            handler, request, caller, payload, request_id
        )
        if isinstance(result, JSONResponse):
            return result
        body, status, headers = result
        return _json(body, status, request_id, headers)
    except _APIError as error:
        return _error(
            error.status,
            error.code,
            error.message,
            request_id,
            retryable=error.retryable,
            challenge=error.challenge,
            allow=error.allow,
        )
    except (catalog.CatalogError, handoff.HandoffError, SubmissionError) as error:
        return _failure(error, request_id)
    except Exception as error:  # noqa: BLE001 - boundary logs once and stays safe
        _LOG.exception("API request failed")
        return _failure(error, request_id)


def _register(
    path: str,
    handlers: dict[str, Any],
    needs: dict[str, str] | None = None,
    body_limit: int = JSON_MAX,
) -> None:
    async def endpoint(request: Request):
        return await _endpoint(request, handlers, needs or {}, body_limit)

    endpoint.__name__ = "api_" + path.strip("/").replace("/", "_").replace("{", "").replace("}", "")
    router.add_api_route(path, endpoint, methods=list(_API_METHODS))


_register("/api/v1/capabilities", {"GET": _capabilities}, {"GET": "any"})
_register("/api/v1/apps", {"GET": _list, "POST": _create}, {"GET": "read", "POST": "manage"})
_register("/api/v1/apps/{app_id}", {"GET": _get}, {"GET": "read"})
_register(
    "/api/v1/apps/{app_id}/visibility",
    {"PUT": _visibility},
    {"PUT": "manage"},
)
_register(
    "/api/v1/apps/{app_id}/team-editing",
    {"PUT": _team_editing},
    {"PUT": "manage"},
)
_register("/api/v1/apps/{app_id}/start", {"POST": _lifecycle("start")}, {"POST": "manage"})
_register("/api/v1/apps/{app_id}/stop", {"POST": _lifecycle("stop")}, {"POST": "manage"})
_register("/api/v1/apps/{app_id}/delete", {"POST": _lifecycle("delete")}, {"POST": "manage"})
_register("/api/v1/apps/{app_id}/retry", {"POST": _retry}, {"POST": "manage"})
_register(
    "/api/v1/apps/{app_id}/operations",
    {"GET": _operations},
    {"GET": "read"},
)
_register(
    "/api/v1/apps/{app_id}/operations/{operation_id}",
    {"GET": _operation},
    {"GET": "read"},
)
_register("/api/v1/apps/{app_id}/source", {"GET": _source_inventory}, {"GET": "read"})
_register(
    "/api/v1/apps/{app_id}/source/file", {"GET": _source_file}, {"GET": "read"}
)
_register("/api/v1/apps/{app_id}/history", {"GET": _history}, {"GET": "read"})
_register("/api/v1/apps/{app_id}/restore", {"POST": _restore}, {"POST": "manage"})
_register("/api/v1/apps/{app_id}/access", {"POST": _access}, {"POST": "use"})
_register(
    "/api/v1/apps/{app_id}/requests", {"POST": _request_app}, {"POST": "use"}
)
_register(
    "/api/v1/apps/{app_id}/submissions",
    {"POST": _begin_submission},
    {"POST": "manage"},
)
_register(
    "/api/v1/submissions/{submission_id}",
    {"GET": _inspect_submission, "PATCH": _write_submission},
    {"GET": "manage", "PATCH": "manage"},
    body_limit=MAX_REQUEST_BODY,
)
_register(
    "/api/v1/submissions/{submission_id}/file",
    {"GET": _staged_file},
    {"GET": "manage"},
)
_register(
    "/api/v1/submissions/{submission_id}/validate",
    {"POST": _validate_submission},
    {"POST": "manage"},
)
_register(
    "/api/v1/submissions/{submission_id}/publish",
    {"POST": _publish_submission},
    {"POST": "manage"},
)
_register(
    "/api/v1/submissions/{submission_id}/cancel",
    {"POST": _cancel_submission},
    {"POST": "manage"},
)
_register(
    "/api/v1/submissions/{submission_id}/files",
    {"POST": _open_upload},
    {"POST": "manage"},
)
router.add_api_route(
    "/api/v1/submissions/{submission_id}/uploads/{upload_id}",
    _upload_endpoint,
    methods=list(_API_METHODS),
)
# Register the JSON not_found fallback after all specific API routes.
_register("/api/v1/{rest:path}", {method: _not_found for method in _API_METHODS})


__all__ = ["router"]
