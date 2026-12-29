"""Wire response shapes used by the CLI.

Only fields the client acts on are typed. Nested documents the client forwards
unchanged (capabilities source/limits, workspace summaries, evidence) remain
mappings so unknown server fields survive.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@dataclass
class Operation:
    id: int = 0
    app_id: str = ""
    kind: str = ""
    state: str = ""
    stage: str = ""
    poll_after_ms: int = 0
    source_version: int = 0
    control_revision: int = 0
    detail: str = ""
    created_at: str = ""
    started_at: str = ""
    updated_at: str = ""
    finished_at: str = ""
    stages: list[dict] = field(default_factory=list)

    @classmethod
    def from_mapping(cls, value: dict | None) -> "Operation | None":
        if not value:
            return None
        return cls(
            id=_as_int(value.get("id")),
            app_id=str(value.get("app_id") or ""),
            kind=str(value.get("kind") or ""),
            state=str(value.get("state") or ""),
            stage=str(value.get("stage") or ""),
            poll_after_ms=_as_int(value.get("poll_after_ms")),
            source_version=_as_int(value.get("source_version")),
            control_revision=_as_int(value.get("control_revision")),
            detail=str(value.get("detail") or ""),
            created_at=str(value.get("created_at") or ""),
            started_at=str(value.get("started_at") or ""),
            updated_at=str(value.get("updated_at") or ""),
            finished_at=str(value.get("finished_at") or ""),
            stages=list(value.get("stages") or []),
        )

    def terminal(self) -> bool:
        return self.state in {"completed", "failed", "skipped", "cancelled"}

    def successful(self) -> bool:
        return self.state == "completed"


@dataclass
class App:
    app_id: str = ""
    name: str = ""
    url: str = ""
    preferred_url: str = ""
    domains: list[dict] = field(default_factory=list)
    status: str = ""
    desired: str = ""
    availability: str = ""
    public: bool = False
    source_version: int = 0
    source_digest: str = ""
    active_version: int = 0
    control_revision: int = 0
    busy: bool = False
    can_manage: bool = False
    can_start: bool = False
    can_stop: bool = False
    can_delete: bool = False
    can_change_visibility: bool = False
    team_editing: bool = False
    can_edit: bool = False
    can_change_team_editing: bool = False
    operation: Operation | None = None
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_mapping(cls, value: dict) -> "App":
        return cls(
            app_id=str(value.get("app_id") or ""),
            name=str(value.get("name") or ""),
            url=str(value.get("url") or ""),
            preferred_url=str(value.get("preferred_url") or ""),
            domains=list(value.get("domains") or []),
            status=str(value.get("status") or ""),
            desired=str(value.get("desired") or ""),
            availability=str(value.get("availability") or ""),
            public=bool(value.get("public")),
            source_version=_as_int(value.get("source_version")),
            source_digest=str(value.get("source_digest") or ""),
            active_version=_as_int(value.get("active_version")),
            control_revision=_as_int(value.get("control_revision")),
            busy=bool(value.get("busy")),
            can_manage=bool(value.get("can_manage")),
            can_start=bool(value.get("can_start")),
            can_stop=bool(value.get("can_stop")),
            can_delete=bool(value.get("can_delete")),
            can_change_visibility=bool(value.get("can_change_visibility")),
            team_editing=bool(value.get("team_editing")),
            can_edit=bool(value.get("can_edit")),
            can_change_team_editing=bool(value.get("can_change_team_editing")),
            operation=Operation.from_mapping(value.get("operation")),
            created_at=str(value.get("created_at") or ""),
            updated_at=str(value.get("updated_at") or ""),
        )

    def open_url(self) -> str:
        return self.preferred_url or self.url

    def has_custom_address(self) -> bool:
        return bool(self.preferred_url) and self.preferred_url != self.url

    def to_mapping(self) -> dict:
        out: dict[str, Any] = {
            "app_id": self.app_id,
            "name": self.name,
            "url": self.url,
        }
        if self.preferred_url:
            out["preferred_url"] = self.preferred_url
        if self.domains:
            out["domains"] = self.domains
        out.update(
            {
                "status": self.status,
                "desired": self.desired,
                "availability": self.availability,
                "public": self.public,
                "source_version": self.source_version,
                "active_version": self.active_version,
                "control_revision": self.control_revision,
                "busy": self.busy,
                "can_manage": self.can_manage,
                "can_start": self.can_start,
                "can_stop": self.can_stop,
                "can_delete": self.can_delete,
                "can_change_visibility": self.can_change_visibility,
                "team_editing": self.team_editing,
                "can_edit": self.can_edit,
                "can_change_team_editing": self.can_change_team_editing,
            }
        )
        if self.operation is not None:
            out["operation"] = operation_to_mapping(self.operation)
        out["created_at"] = self.created_at
        out["updated_at"] = self.updated_at
        return out


def operation_to_mapping(operation: Operation) -> dict:
    out: dict[str, Any] = {
        "id": operation.id,
        "app_id": operation.app_id,
        "kind": operation.kind,
        "state": operation.state,
    }
    for key, value in (
        ("stage", operation.stage),
        ("poll_after_ms", operation.poll_after_ms),
        ("source_version", operation.source_version),
        ("control_revision", operation.control_revision),
        ("detail", operation.detail),
        ("started_at", operation.started_at),
        ("updated_at", operation.updated_at),
        ("finished_at", operation.finished_at),
        ("stages", operation.stages),
    ):
        if value:
            out[key] = value
    out["created_at"] = operation.created_at
    return out


@dataclass
class Capabilities:
    api_version: str = ""
    audience: str = ""
    scopes: list[str] = field(default_factory=list)
    source: dict = field(default_factory=dict)
    oauth: dict = field(default_factory=dict)
    limits: dict = field(default_factory=dict)
    features: dict = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, value: dict) -> "Capabilities":
        return cls(
            api_version=str(value.get("api_version") or ""),
            audience=str(value.get("audience") or ""),
            scopes=list(value.get("scopes") or []),
            source=dict(value.get("source") or {}),
            oauth=dict(value.get("oauth") or {}),
            limits=dict(value.get("limits") or {}),
            features=dict(value.get("features") or {}),
        )

    def limit(self, name: str) -> int:
        return _as_int(self.limits.get(name))

    def feature(self, name: str) -> bool:
        return self.features.get(name) is True


@dataclass
class Me:
    email: str = ""
    workspace_id: str = ""
    workspace_kind: str = ""
    workspace_name: str = ""
    workspace_domain: str = ""
    workspace_host: str = ""
    audience: str = ""
    scope: str = ""
    expires_at: str = ""

    @classmethod
    def from_mapping(cls, value: dict) -> "Me":
        user = dict(value.get("user") or {})
        workspace = dict(value.get("workspace") or {})
        auth = dict(value.get("auth") or {})
        return cls(
            email=str(user.get("email") or ""),
            workspace_id=str(workspace.get("id") or ""),
            workspace_kind=str(workspace.get("kind") or ""),
            workspace_name=str(workspace.get("name") or ""),
            workspace_domain=str(workspace.get("domain") or ""),
            workspace_host=str(workspace.get("host") or ""),
            audience=str(auth.get("audience") or ""),
            scope=str(auth.get("scope") or ""),
            expires_at=str(auth.get("expires_at") or ""),
        )


@dataclass
class HandoffGrant:
    access_token: str = ""
    token_type: str = "Bearer"
    expires_in: int = 0
    scope: str = ""

    @classmethod
    def from_mapping(cls, value: dict) -> "HandoffGrant":
        if not isinstance(value, dict):
            raise ValueError("handoff grant response must be an object")
        access_token = value.get("access_token")
        if not isinstance(access_token, str) or not access_token.strip():
            raise ValueError("handoff grant response contained no access token")
        if any(
            char.isspace() or ord(char) < 0x21 or ord(char) == 0x7F
            for char in access_token
        ):
            raise ValueError("handoff grant contained an invalid access token")
        token_type = value.get("token_type")
        if not isinstance(token_type, str) or token_type.strip().lower() != "bearer":
            raise ValueError("handoff grant used an unsupported token type")
        expires_in = value.get("expires_in")
        if (
            isinstance(expires_in, bool)
            or not isinstance(expires_in, int)
            or not 1 <= expires_in <= 900
        ):
            raise ValueError("handoff grant expires_in must be between 1 and 900 seconds")
        scope = value.get("scope")
        if not isinstance(scope, str):
            raise ValueError("handoff grant scope must be a string")
        return cls(
            access_token=access_token,
            token_type="Bearer",
            expires_in=expires_in,
            scope=scope,
        )


@dataclass
class AppsResponse:
    apps: list[App] = field(default_factory=list)
    next_cursor: str = ""
    workspace: dict | None = None

    @classmethod
    def from_mapping(cls, value: dict) -> "AppsResponse":
        workspace = value.get("workspace")
        return cls(
            apps=[App.from_mapping(item) for item in value.get("apps") or []],
            next_cursor=str(value.get("next_cursor") or ""),
            workspace=dict(workspace) if workspace else None,
        )


@dataclass
class Submission:
    submission_id: str = ""
    app_id: str = ""
    mode: str = ""
    base_version: int = 0
    submission_revision: int = 0
    state: str = ""
    expires_at: str = ""
    server_time: str = ""
    replayed: bool = False
    limits: dict = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, value: dict) -> "Submission":
        return cls(
            submission_id=str(value.get("submission_id") or ""),
            app_id=str(value.get("app_id") or ""),
            mode=str(value.get("mode") or ""),
            base_version=_as_int(value.get("base_version")),
            submission_revision=_as_int(value.get("submission_revision")),
            state=str(value.get("state") or ""),
            expires_at=str(value.get("expires_at") or ""),
            server_time=str(value.get("server_time") or ""),
            replayed=bool(value.get("replayed")),
            limits=dict(value.get("limits") or {}),
        )


@dataclass
class Inspection:
    submission_id: str = ""
    app_id: str = ""
    mode: str = ""
    state: str = ""
    submission_revision: int = 0
    base_version: int = 0
    files: list[dict] = field(default_factory=list)
    uploads: list[dict] = field(default_factory=list)
    receipt: dict | None = None
    next_cursor: str = ""
    limit_hit: bool = False
    complete: bool = False
    items_total: int = 0

    @classmethod
    def from_mapping(cls, value: dict) -> "Inspection":
        receipt = value.get("receipt")
        return cls(
            submission_id=str(value.get("submission_id") or ""),
            app_id=str(value.get("app_id") or ""),
            mode=str(value.get("mode") or ""),
            state=str(value.get("state") or ""),
            submission_revision=_as_int(value.get("submission_revision")),
            base_version=_as_int(value.get("base_version")),
            files=list(value.get("files") or []),
            uploads=list(value.get("uploads") or []),
            receipt=dict(receipt) if receipt else None,
            next_cursor=str(value.get("next_cursor") or ""),
            limit_hit=bool(value.get("limit_hit")),
            complete=bool(value.get("complete")),
            items_total=_as_int(value.get("items_total")),
        )


@dataclass
class Validation:
    submission_id: str = ""
    submission_revision: int = 0
    success: bool = False
    issues: list[dict] = field(default_factory=list)
    complete: bool = False
    items_total: int = 0
    next_cursor: str = ""

    @classmethod
    def from_mapping(cls, value: dict) -> "Validation":
        return cls(
            submission_id=str(value.get("submission_id") or ""),
            submission_revision=_as_int(value.get("submission_revision")),
            success=bool(value.get("success")),
            issues=list(value.get("issues") or []),
            complete=bool(value.get("complete")),
            items_total=_as_int(value.get("items_total")),
            next_cursor=str(value.get("next_cursor") or ""),
        )


@dataclass
class OpenUpload:
    submission_id: str = ""
    submission_revision: int = 0
    upload_id: str = ""
    path: str = ""
    replayed: bool = False

    @classmethod
    def from_mapping(cls, value: dict) -> "OpenUpload":
        return cls(
            submission_id=str(value.get("submission_id") or ""),
            submission_revision=_as_int(value.get("submission_revision")),
            upload_id=str(value.get("upload_id") or ""),
            path=str(value.get("path") or ""),
            replayed=bool(value.get("replayed")),
        )


@dataclass
class UploadChunk:
    submission_id: str = ""
    submission_revision: int = 0
    upload_id: str = ""
    next_offset: int = 0
    size: int = 0
    sha256: str = ""
    complete: bool = False
    replayed: bool = False

    @classmethod
    def from_mapping(cls, value: dict) -> "UploadChunk":
        return cls(
            submission_id=str(value.get("submission_id") or ""),
            submission_revision=_as_int(value.get("submission_revision")),
            upload_id=str(value.get("upload_id") or ""),
            next_offset=_as_int(value.get("next_offset")),
            size=_as_int(value.get("size")),
            sha256=str(value.get("sha256") or ""),
            complete=bool(value.get("complete")),
            replayed=bool(value.get("replayed")),
        )


@dataclass
class PublishResult:
    publish: dict = field(default_factory=dict)
    status: int = 0
    operation_id: int = 0

    @property
    def version(self) -> int:
        return _as_int(self.publish.get("version"))

    @property
    def submission_id(self) -> str:
        return str(self.publish.get("submission_id") or "")

    @property
    def deployment_requested(self) -> bool:
        return bool(self.publish.get("deployment_requested"))

    @property
    def app(self) -> App:
        return App.from_mapping(dict(self.publish.get("app") or {}))


@dataclass
class Cancel:
    submission_id: str = ""
    state: str = ""
    submission_revision: int = 0
    replayed: bool = False

    @classmethod
    def from_mapping(cls, value: dict) -> "Cancel":
        return cls(
            submission_id=str(value.get("submission_id") or ""),
            state=str(value.get("state") or ""),
            submission_revision=_as_int(value.get("submission_revision")),
            replayed=bool(value.get("replayed")),
        )


@dataclass
class HistoryPage:
    revisions: list[dict] = field(default_factory=list)
    next_before_version: int = 0

    @classmethod
    def from_mapping(cls, value: dict) -> "HistoryPage":
        return cls(
            revisions=list(value.get("revisions") or []),
            next_before_version=_as_int(value.get("next_before_version")),
        )


@dataclass
class OperationsPage:
    app_id: str = ""
    operations: list[Operation] = field(default_factory=list)
    next_before_operation_id: int = 0

    @classmethod
    def from_mapping(cls, value: dict) -> "OperationsPage":
        operations = []
        for item in value.get("operations") or []:
            if isinstance(item, dict):
                operation = Operation.from_mapping(item)
                if operation is not None:
                    operations.append(operation)
        return cls(
            app_id=str(value.get("app_id") or ""),
            operations=operations,
            next_before_operation_id=_as_int(
                value.get("next_before_operation_id")
            ),
        )


@dataclass
class AppResponse:
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    encoding: str = ""
    truncated: bool = False
    timed_out: bool = False
    duration_ms: int = 0
    checked_at: str = ""
    evidence: dict = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, value: dict) -> "AppResponse":
        return cls(
            status=_as_int(value.get("status")),
            headers=dict(value.get("headers") or {}),
            body=str(value.get("body") or ""),
            encoding=str(value.get("encoding") or ""),
            truncated=bool(value.get("truncated")),
            timed_out=bool(value.get("timed_out")),
            duration_ms=_as_int(value.get("duration_ms")),
            checked_at=str(value.get("checked_at") or ""),
            evidence=dict(value.get("evidence") or {}),
        )


@dataclass
class AppAccess:
    app_id: str = ""
    url: str = ""
    header_name: str = ""
    key: str = ""
    expires_at: str = ""

    @classmethod
    def from_mapping(cls, value: dict) -> "AppAccess":
        return cls(
            app_id=str(value.get("app_id") or ""),
            url=str(value.get("url") or ""),
            header_name=str(value.get("header_name") or ""),
            key=str(value.get("key") or ""),
            expires_at=str(value.get("expires_at") or ""),
        )
