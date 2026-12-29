"""Concise server and tool instructions shared by the MCP adapter.

The text gives connected clients the source, deployment and verification
contract without repeating long guidance in every tool result.
"""

from __future__ import annotations

from ..starters import _catalog

_STARTERS = ", ".join(_catalog.selections())

RUNTIME_GUIDANCE = (
    "Run one HTTP server bound to 0.0.0.0 on port 5000 with GET /healthz "
    "returning HTTP 200. Override with runtime.port and runtime.healthPath in "
    'optional root easley.json; for example {"runtime":{"port":80,'
    '"healthPath":"/"}}. The declared port must match the listener. Static '
    "sites also need a web server started by the Dockerfile. Store durable "
    "data under /data; set DATA_DIR=/data and any PORT default your app needs "
    "in the Dockerfile. Runtime secrets are unavailable during builds. Each "
    "build has a 15-minute deadline after capacity is acquired."
)

SOURCE_GUIDANCE = (
    "Source is one complete editable Docker build context with an editable "
    "root Dockerfile and optional .dockerignore. The Dockerfile owns the "
    "language, dependency installation, compilation and startup command; "
    "Easley does not rewrite it. Procfile, app.json and CHECKS are rejected. "
    "At most 2 MiB per file and 16 MiB and 5000 files per project; decoded "
    "inline bytes and serialized arguments are separately bounded by limits. "
    "Optional easley.json may declare metadata-only secrets (uppercase "
    "environment-variable names the app reads) and outboundHosts (DNS names "
    "the app calls); it stores no values and grants no egress. Never submit "
    "secrets, local credential files or directories, databases, caches or "
    "VCS metadata. Keep .env.example files free of credentials. Validation "
    "checks structure, not compilation or runtime behavior."
)

REPLAY_GUIDANCE = (
    "request_id and request_created_at are durable replay identities. Reuse "
    "the same values with identical arguments only to retry a lost reply; "
    "corrected requests need a new request_id."
)

VERIFICATION_GUIDANCE = (
    "Publishing accepts source before asynchronous build and deployment "
    "finish. Record deployment_operation_id from deploy_app, then poll "
    "get_app(app_id, operation_id=<deployment_operation_id>) until "
    "operation.state is completed, failed, skipped or cancelled; follow "
    "poll_after_ms when present. app.operation is only the latest operation. "
    "Serving is verified only when fresh app.availability is \"running\" and "
    "app.active_version equals the accepted version. A terminal failure does "
    "not prove serving. A stopped app accepts source-only publication and "
    "stays stopped until the creator starts it."
)

WORKSPACE_GUIDANCE = (
    "Every workspace is on the Free plan and shares its app allowance across "
    "members. Check workspace.app_quota from list_apps; empty, stopped, "
    "building, running, failed and deleting apps count until deletion "
    "completes. MCP tools are restricted to the caller's workspace and "
    "workspace membership; they cannot read or change another workspace. "
    "Deploy requires the app creator or enabled workspace editing. Start, "
    "stop and retry require the creator."
)

CLI_FALLBACK_GUIDANCE = (
    "Use the Easley CLI or HTTP API for staged or incremental source edits, "
    "validate-only staging, source history, Delete, visibility, team editing, "
    "restore, app-use keys and direct app requests. issue_api_access returns a "
    "single-use handoff_code and exchange_url for temporary API access. Versioned "
    "Customers source is available as easley:// MCP resources. "
    "Read the manifest and its file resources, include the license and "
    "use one incremental HTTP submission against the app's current source "
    "version to add the block to an existing project."
)

APP_INSTRUCTIONS = (
    "Workflow: 1) create_app(name, request_id, request_created_at). "
    "2) deploy_app(app_id, base_version, files or starter, request_id, "
    f"request_created_at). For a new generic app, use starter:\"{_catalog.DEFAULT_SELECTION}\". "
    f"The maintained starters are {_STARTERS}. base_version is the current "
    "source_version, 0 for an empty app. 3) Poll get_app(app_id, "
    "operation_id=<deployment_operation_id>) and verify fresh availability "
    "and active_version. 4) Inspect current source or issue an API token with "
    "issue_api_access and the HTTP API or Easley CLI. 5) Use manage_app for "
    "creator start, stop or retry; use the CLI or HTTP API for Delete, "
    "visibility, team editing and restore.\n\n"
    + SOURCE_GUIDANCE
    + " "
    + RUNTIME_GUIDANCE
    + "\n\n"
    + REPLAY_GUIDANCE
    + " "
    + VERIFICATION_GUIDANCE
    + "\n\n"
    + WORKSPACE_GUIDANCE
    + " "
    + CLI_FALLBACK_GUIDANCE
)

CREATE_INSTRUCTIONS = (
    "The empty private app owns this workspace name immediately; no source, "
    "starter, build or runtime started. Next deploy complete source with "
    "deploy_app(app_id, base_version:0, files or starter, request_id, "
    "request_created_at), then poll get_app(operation_id) for that deployment."
)

LARGE_FILES_HINT = (
    "Editable files were too large to return inline. Read current source in "
    'bounded pages with get_app(app_id, source={kind:"inventory"}) and '
    'source={kind:"file", path:..., version:...}.'
)
