"""Read-only operator diagnostics and recovery of already queued app work.

The operator entry point owns flags, configuration loading and output. This
module owns the store and provider projections: one app's detail record, the
bounded doctor comparison, deploy and runtime logs, and execution of a build
operation that is already queued.

``app_detail``, ``doctor``, ``deploy_logs`` and ``runtime_logs`` open the
installation read-only. They never create an operation, source revision,
lifecycle intent or provider resource. ``retry_queued`` requires an existing
positive operation ID and refuses to queue a new retry, because a new request
needs persisted creator attribution. It takes the same shared runtime lock and
verified source snapshot the serving process uses.

Runtime logs use the stored provider handle and the Dokku ``logs`` command.
Doctor uses the same bounded provider inspection as the server. Neither
reports provider application names, host paths or command output as
application-facing values.

Retry reports the same bounded failure summary as the public operation API.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import BinaryIO

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..apps.catalog import (
    OPERATION_COMPLETED,
    OPERATION_CREATE,
    OPERATION_DELETE,
    OPERATION_DEPLOY,
    OPERATION_QUEUED,
    OPERATION_RETRY,
    OPERATION_RUNNING,
    OPERATION_START,
    OPERATION_STOP,
    STATE_DELETING,
    STATE_FAILED,
    STATE_STARTING,
    STATE_STOPPING,
)
from ..apps.hosting import runtime_executor
from ..apps.publication import PublicationLimits, PublicationService
from ..config import Config
from ..runtime.commands import CommandResult, CommandRunner, ProcessRunner
from ..runtime.dokku import (
    HEALTH_FAILED,
    HEALTH_OK,
    IDENTITY_MISMATCH,
    IDENTITY_UNAVAILABLE,
    IDENTITY_UNKNOWN,
    IDENTITY_UNVERIFIED,
    IDENTITY_VERIFIED,
    ROUTING_FAILED,
    ROUTING_PENDING,
    ROUTING_VERIFIED,
    Dokku,
    InspectRequest,
    InspectResult,
    ResourceBounds,
    require_app_handle,
    resolve_provider_app,
    valid_app_id,
)
from ..runtime.network import NetworkPolicy
from ..runtime.provider import RuntimeProvider, probe_loopback
from ..source import gitstore, locks
from ..source.manifest import ManifestError, parse
from ..store import models
from ..store.database import Database
from ..store.readonly import open_readonly

CHECK_OK = "ok"
CHECK_PENDING = "pending"
CHECK_MISMATCH = "mismatch"
CHECK_UNVERIFIED = "unverified"
CHECK_FAILED = "failed"
CHECK_UNAVAILABLE = "unavailable"

RESULT_OK = "ok"
RESULT_PENDING = "pending"
RESULT_UNVERIFIED = "unverified"
RESULT_MISMATCH = "mismatch"
RESULT_FAILED = "failed"

DIAGNOSTIC_BYTE_LIMIT = 4096
"""Largest operator-only diagnostic detail retained in a report."""

DOCTOR_TIMEOUT = 30.0
"""Seconds one read-only doctor inspection may take."""

RUNTIME_LOG_TIMEOUT = 30.0
"""Seconds one bounded runtime log snapshot may take."""

RUNTIME_LOG_BYTE_LIMIT = 256 << 10
"""Largest runtime log tail written for one non-following request."""

DEFAULT_RUNTIME_LOG_LINES = 100
"""Runtime log lines returned when the caller does not choose a count."""

MAX_RUNTIME_LOG_LINES = 10000
"""Largest runtime log line count accepted."""

RETRY_WAIT_TIMEOUT = 20 * 60.0
"""Seconds one already queued build may run before it is cancelled."""

MAX_LISTED_ENTRIES = 8
"""Provider list entries named in one doctor detail."""

_FAIL_CLOSED_RUNTIME = frozenset({"mismatch", "unknown", "unavailable"})
_RECOVERABLE_KINDS = frozenset({
    OPERATION_DEPLOY, OPERATION_RETRY, OPERATION_START, OPERATION_STOP, OPERATION_DELETE,
})
_BUSY_STATES = frozenset({STATE_STARTING, STATE_STOPPING, STATE_DELETING})


class DiagnosticsError(Exception):
    """An operator diagnostic request cannot be completed safely."""

    def __init__(self, message: str, *, code: str = "internal_error") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class RetryResult:
    """The terminal operation view and whether it completed successfully."""

    operation: dict[str, object]
    completed: bool


def app_detail(
    config: Config,
    app_id: str,
    *,
    include_logs: bool = False,
    operation_id: int = 0,
) -> dict[str, object]:
    """Return the operator-only detail record for one live app.

    ``include_logs`` adds the bounded raw log and stage trail of the selected
    operation. With ``operation_id`` zero that is the newest operation; without
    logs it is the newest operation of any kind.
    """
    app_id = _require_app_id("app", app_id)
    if operation_id < 0:
        raise DiagnosticsError("app: -operation must be positive")
    with open_readonly(Path(config.db_path)) as session:
        app = _live_app(session, app_id)
        view: dict[str, object] = {"app": _app_view(app)}
        if app.current_version > 0:
            revision = session.get(
                models.AppRevision, (app.id, app.current_version)
            )
            if revision is not None:
                view["current_revision"] = _revision_view(revision)

        operation = _selected_operation(
            session,
            app,
            operation_id,
            include_create=not include_logs,
        )
        if operation is not None:
            view["operation"] = (
                _operator_log_view(operation)
                if include_logs
                else _operator_operation_view(operation)
            )
        view["runtime_identity"] = _runtime_identity_view(app)
        return view


def doctor(
    config: Config,
    app_id: str,
    *,
    runner: CommandRunner | None = None,
    provider: Dokku | None = None,
    cancel: Event | None = None,
    timeout: float = DOCTOR_TIMEOUT,
) -> dict[str, object]:
    """Compare recorded app state with read-only provider evidence.

    The inspection never reconciles, activates, configures, builds or starts
    anything. A missing provider handle is a pending state, not an error.
    """
    app_id = _require_app_id("doctor", app_id)
    inspection = provider or _inspection_provider(config, runner)
    with open_readonly(Path(config.db_path)) as session:
        app = _live_app(session, app_id)
        workspace = session.get(models.Workspace, app.workspace_id)
        if workspace is None:
            raise DiagnosticsError("doctor: the app's workspace is missing")

        report = _doctor_report(config, app, workspace)
        operation = _latest_operation(session, app.id, include_create=True)
        build_version = 0
        if operation is not None and operation.kind != OPERATION_CREATE:
            report["operation_id"] = operation.id
            report["operation_kind"] = operation.kind
            _put(report, "operation_stage", operation.stage)
            report["operation_state"] = operation.state
            _put(report, "operation_detail", _clamp(operation.detail))
            if operation.kind in (OPERATION_DEPLOY, OPERATION_RETRY):
                build_version = operation.source_version
        report["build_version"] = build_version

        checks: list[dict[str, str]] = []

        def add(name: str, status: str, detail: str = "") -> None:
            check = {"name": name, "status": status}
            if detail:
                check["detail"] = _clamp(detail)
            checks.append(check)

        _add_recorded_checks(add, app, operation, build_version)
        if app.deleted_at is not None:
            add(
                "provider",
                CHECK_OK,
                "app was terminally deleted; no provider resource is expected",
            )
        else:
            with _cancel_scope(cancel, timeout) as deadline:
                facts, supported, inspect_error = _inspect(session, app, inspection, deadline)
            _add_provider_checks(add, app, facts, supported, inspect_error)
        report["checks"] = checks
        result, problems = _summarize(checks)
        report["result"] = result
        report["problems"] = problems
        return report


def deploy_logs(
    config: Config, app_id: str, *, operation_id: int = 0
) -> str:
    """Return the bounded raw stage log for one operation.

    An operation ID of zero selects the newest non-create operation.
    """
    app_id = _require_app_id("logs", app_id)
    if operation_id < 0:
        raise DiagnosticsError("logs: -operation must be positive")
    with open_readonly(Path(config.db_path)) as session:
        app = _live_app(session, app_id)
        operation = _selected_operation(
            session, app, operation_id, include_create=False
        )
        if operation is None:
            raise DiagnosticsError("That app has no recorded operation.")
        return operation.logs


def runtime_logs(
    config: Config,
    app_id: str,
    *,
    out: BinaryIO,
    follow: bool = False,
    lines: int = 0,
    runner: CommandRunner | None = None,
    cancel: Event | None = None,
    timeout: float = RUNTIME_LOG_TIMEOUT,
) -> None:
    """Stream current provider output for one app through the stored handle.

    ``lines`` bounds the initial history; zero selects the default. A
    non-following request writes one bounded tail after the command ends.
    """
    app_id = _require_app_id("logs", app_id)
    if lines < 0:
        raise DiagnosticsError("logs: -lines must not be negative")
    if lines == 0:
        lines = DEFAULT_RUNTIME_LOG_LINES
    if lines > MAX_RUNTIME_LOG_LINES:
        raise DiagnosticsError(
            f"logs: -lines must be at most {MAX_RUNTIME_LOG_LINES}"
        )
    if out is None:
        raise DiagnosticsError("logs: runtime logs require an output writer")
    with open_readonly(Path(config.db_path)) as session:
        app = _live_app(session, app_id)
        if not app.provider_handle:
            raise DiagnosticsError(
                "That app has no runtime to read logs from."
            )
        provider_app = _provider_app(app)

    command_runner = runner or ProcessRunner()
    args = ["logs", provider_app]
    if follow:
        args.append("--tail")
    args.extend(["--num", str(lines)])

    if follow:
        result = _stream_logs(
            command_runner, args, out, cancel=cancel, timeout=None
        )
        _raise_stream_failure(result, allow_cancel=cancel)
        return

    sink = _TailSink(RUNTIME_LOG_BYTE_LIMIT)
    result = _stream_logs(
        command_runner, args, sink, cancel=cancel, timeout=timeout
    )
    try:
        out.write(sink.data())
    except (OSError, ValueError) as exc:
        raise DiagnosticsError(f"logs: write output: {exc}") from exc
    _raise_stream_failure(result, allow_cancel=None)


def retry_queued(
    config: Config,
    app_id: str,
    *,
    operation_id: int,
    runner: CommandRunner | None = None,
    cancel: Event | None = None,
    wait_timeout: float = RETRY_WAIT_TIMEOUT,
) -> RetryResult:
    """Run one explicitly selected, already queued operation and read its result."""
    app_id = _require_app_id("retry", app_id)
    if operation_id < 0:
        raise DiagnosticsError("retry: -operation must be positive")
    if operation_id == 0:
        with open_readonly(Path(config.db_path)) as session:
            _live_app(session, app_id)
        raise DiagnosticsError(
            "retry: Operator-initiated changes are not supported yet: they need "
            "persisted creator attribution. Request the retry as the app "
            "creator through the dashboard or /api/v1, or recover an already "
            f"queued operation with `easley retry -app {app_id} -operation "
            "<operation-id>`.",
            code="operator_action_unsupported",
        )
    database = Database(Path(config.db_path))
    try:
        with database.read() as session:
            app = _live_app(session, app_id)
            operation = session.get(models.AppOperation, operation_id)
            if operation is None or operation.app_id != app.id:
                raise DiagnosticsError(
                    "That operation does not belong to this app."
                )
            if operation.state != OPERATION_QUEUED:
                raise DiagnosticsError(
                    f"retry: operation {operation.id} is {operation.state}; "
                    "only an already queued operation can be recovered"
                )
            if operation.kind not in _RECOVERABLE_KINDS:
                raise DiagnosticsError("retry: unrecognized queued operation")

        source_root = Path(config.sources_dir).absolute()
        lock_root = Path(locks.root(config.submissions_dir))
        manager = locks.Manager(lock_root)
        provider = RuntimeProvider(
            database, config, runner or ProcessRunner()
        )
        publication = PublicationService(
            database,
            source_root,
            git=gitstore.Store(source_root),
            limits=PublicationLimits.from_source_limits(
                config.source_submission
            ),
            lock_root=lock_root,
        )
        executor = runtime_executor(
            database, provider, manager, publication, source_root, Path(config.data_dir).absolute(),
        )
        with _cancel_scope(cancel, wait_timeout) as deadline:
            assert deadline is not None
            try:
                executor.run(operation_id, deadline)
            except Exception as exc:
                raise DiagnosticsError(f"retry: {exc}") from exc
            while not deadline.is_set():
                with database.read() as session:
                    final = session.get(models.AppOperation, operation_id)
                    if final is None:
                        raise DiagnosticsError("That operation was not found.")
                    if final.state not in (OPERATION_QUEUED, OPERATION_RUNNING):
                        return RetryResult(
                            operation=_public_operation_view(final),
                            completed=final.state == OPERATION_COMPLETED,
                        )
                deadline.wait(0.25)
            raise DiagnosticsError("retry: operation wait cancelled")
    finally:
        database.close()


def _doctor_report(
    config: Config, app: models.App, workspace: models.Workspace
) -> dict[str, object]:
    report: dict[str, object] = {
        "app_id": app.id,
        "workspace_id": app.workspace_id,
        "workspace_host": workspace.host,
        "name": app.name,
        "source_version": app.current_version,
        "active_version": app.active_version,
        "build_version": 0,
        "recorded_status": app.state,
        "desired": app.desired,
    }
    if app.origin:
        report["url"] = config.site_origin(app.origin).rstrip("/") + "/"
    _put(report, "port", app.port)
    _put(report, "provider_handle", app.provider_handle)
    _put(report, "active_source_digest", app.active_digest)
    _put(report, "active_image_id", app.active_image_id)
    _put(report, "active_container_id", app.active_container_id)
    _put(report, "runtime_outcome", app.runtime_outcome)
    _put(report, "observed_attempt_version", app.observed_attempt_version)
    _put(report, "observed_source_version", app.observed_version)
    _put(report, "observed_source_digest", app.observed_digest)
    _put(report, "observed_image_id", app.observed_image_id)
    _put(report, "observed_container_id", app.observed_container_id)
    return report


def _add_recorded_checks(
    add,
    app: models.App,
    operation: models.AppOperation | None,
    build_version: int,
) -> None:
    if app.current_version <= 0:
        add(
            "source-record",
            CHECK_PENDING,
            "no source version has been published",
        )
    else:
        add(
            "source-record",
            CHECK_OK,
            f"current source version {app.current_version}",
        )
    _add_recorded_release(add, app)
    _add_recorded_build(add, app, operation, build_version)
    _add_recorded_operation(add, operation)
    _add_recorded_runtime(add, app)


def _add_recorded_release(add, app: models.App) -> None:
    active = app.active_version
    if active > app.current_version:
        add(
            "release-record",
            CHECK_MISMATCH,
            f"recorded active release {active} is ahead of the current source "
            f"version {app.current_version}",
        )
    elif active == app.current_version and app.current_version > 0:
        add(
            "release-record",
            CHECK_OK,
            f"recorded active release {active} matches the current source",
        )
    elif active == 0:
        if app.state in _BUSY_STATES:
            add(
                "release-record",
                CHECK_PENDING,
                "no active release has been recorded yet",
            )
        else:
            add(
                "release-record",
                CHECK_UNVERIFIED,
                "no verified active release is recorded",
            )
    elif app.state == STATE_STARTING:
        add(
            "release-record",
            CHECK_PENDING,
            f"update to source version {app.current_version} is in progress; "
            f"the last healthy release {active} is expected to serve",
        )
    elif app.state == STATE_FAILED:
        add(
            "release-record",
            CHECK_PENDING,
            f"the last update to source version {app.current_version} failed; "
            f"the last healthy release {active} remains recorded as active",
        )
    elif app.runtime_outcome in _FAIL_CLOSED_RUNTIME:
        add(
            "release-record",
            CHECK_MISMATCH,
            f"runtime outcome {app.runtime_outcome!r} means the recorded "
            f"release {active} is not proven to serve",
        )
    else:
        add(
            "release-record",
            CHECK_OK,
            f"recorded active release {active} trails the current source "
            f"version {app.current_version}",
        )


def _add_recorded_build(
    add,
    app: models.App,
    operation: models.AppOperation | None,
    build_version: int,
) -> None:
    kind = operation.kind if operation is not None else ""
    if kind not in (OPERATION_DEPLOY, OPERATION_RETRY):
        add("build-record", CHECK_PENDING, "no build operation has been recorded")
    elif build_version > app.current_version:
        add(
            "build-record",
            CHECK_MISMATCH,
            f"recorded build target {build_version} is ahead of the current "
            f"source version {app.current_version}",
        )
    else:
        add("build-record", CHECK_OK, f"recorded build target {build_version}")


def _add_recorded_operation(
    add, operation: models.AppOperation | None
) -> None:
    if operation is None:
        add(
            "operation-record",
            CHECK_PENDING,
            "no operation has been recorded",
        )
    elif operation.state == OPERATION_RUNNING and operation.stage == "running":
        add(
            "operation-record",
            CHECK_PENDING,
            f"operation {operation.id} is queued or starting",
        )
    else:
        add(
            "operation-record",
            CHECK_OK,
            f"operation {operation.id} ({operation.kind}) at stage "
            f"{operation.stage} ({operation.state})",
        )


def _add_recorded_runtime(add, app: models.App) -> None:
    if not app.runtime_outcome:
        return
    if app.runtime_outcome in _FAIL_CLOSED_RUNTIME:
        add(
            "runtime-record",
            CHECK_MISMATCH,
            f"recorded runtime outcome {app.runtime_outcome!r}: attempted "
            f"version {app.observed_attempt_version}, observed serving version "
            f"{app.observed_version}, digest {app.observed_digest!r}, image "
            f"{app.observed_image_id!r}, container {app.observed_container_id!r}",
        )
    elif app.runtime_outcome == "verified":
        add(
            "runtime-record",
            CHECK_OK,
            f"recorded runtime outcome verified for active release "
            f"{app.active_version}",
        )
    else:
        add(
            "runtime-record",
            CHECK_UNVERIFIED,
            f"recorded runtime outcome {app.runtime_outcome!r} is not certified",
        )


def _inspect(
    session: Session,
    app: models.App,
    provider: Dokku,
    cancel: Event | None,
) -> tuple[InspectResult, bool, Exception | None]:
    if not app.provider_handle:
        return InspectResult(), False, None
    supported = (
        app.active_version > 0
        and _canonical_digest(app.active_digest)
    )
    expected_version = app.active_version if supported else 0
    expected_digest = app.active_digest if supported else ""
    container_port = 0
    health_path = ""
    if app.active_version > 0:
        revision = session.get(
            models.AppRevision, (app.id, app.active_version)
        )
        if revision is None:
            raise DiagnosticsError(
                f"doctor: load active revision: revision "
                f"{app.active_version} is missing"
            )
        container_port, health_path = _manifest_runtime(revision.manifest_json)
    request = InspectRequest(
        app_id=app.id,
        provider_app=app.provider_handle,
        port=app.port,
        container_port=container_port,
        health_path=health_path,
        expected_version=expected_version,
        expected_digest=expected_digest,
    )
    try:
        result = provider.inspect(request, cancel=cancel)
    except (OSError, RuntimeError, ValueError) as exc:
        return InspectResult(), supported, exc
    return result, supported, None


def _add_provider_checks(
    add,
    app: models.App,
    facts: InspectResult,
    supported: bool,
    inspect_error: Exception | None,
) -> None:
    if not app.provider_handle:
        add(
            "provider",
            CHECK_PENDING,
            "no provider handle has been recorded yet; deploy the app to "
            "prepare one",
        )
        return
    if inspect_error is not None:
        add("provider", CHECK_UNAVAILABLE, str(inspect_error))
        return
    if not facts.apps_read:
        add(
            "provider",
            CHECK_UNAVAILABLE,
            "could not read the provider app list: " + facts.error,
        )
        return
    add("provider", CHECK_OK, f"inspected provider app {facts.app}")
    running = facts.exists and app.active_version > 0

    if facts.exists:
        add("provider-app", CHECK_OK, facts.app + " exists")
    elif running:
        add(
            "provider-app",
            CHECK_FAILED,
            "a release is recorded as active but the provider app is missing",
        )
    else:
        add("provider-app", CHECK_PENDING, "provider app does not exist yet")

    if facts.exists and not facts.scale_read:
        add(
            "formation",
            CHECK_UNAVAILABLE,
            "could not read the configured provider formation",
        )
    elif facts.exists and facts.scale_web != 1:
        add(
            "formation",
            CHECK_MISMATCH,
            f"configured web count is {facts.scale_web}, want 1",
        )
    elif facts.exists:
        add("formation", CHECK_OK, "configured web=1")
    else:
        add("formation", CHECK_PENDING, "provider app does not exist yet")

    if not facts.exists and running:
        add(
            "container-state",
            CHECK_FAILED,
            "a release is recorded as active but the provider app is missing",
        )
    elif not facts.exists:
        add(
            "container-state",
            CHECK_PENDING,
            "provider app does not exist yet",
        )
    elif (
        not facts.deployed_read
        or not facts.processes_read
        or not facts.running_read
    ):
        add(
            "container-state",
            CHECK_UNAVAILABLE,
            "could not read provider process state",
        )
    elif not facts.deployed:
        add(
            "container-state",
            CHECK_PENDING,
            "provider app is not deployed yet",
        )
    elif facts.running != "true":
        add(
            "container-state",
            CHECK_FAILED,
            f"provider running state is {facts.running!r}, want true",
        )
    elif facts.processes < 1:
        add(
            "container-state",
            CHECK_FAILED,
            "provider reports no running process",
        )
    else:
        add(
            "container-state",
            CHECK_OK,
            f"provider reports {facts.processes} running process(es)",
        )

    if not facts.exists:
        add("web-container", CHECK_PENDING, "provider app does not exist yet")
    elif not facts.deployed_read:
        add(
            "web-container",
            CHECK_UNAVAILABLE,
            "could not read provider deploy state",
        )
    elif not facts.deployed:
        add(
            "web-container",
            CHECK_PENDING,
            "provider app is not deployed yet",
        )
    elif not facts.scale_read:
        add(
            "web-container",
            CHECK_UNAVAILABLE,
            "could not read the configured provider formation",
        )
    elif facts.scale_web < 1:
        add("web-container", CHECK_MISMATCH, "no web process is configured")
    elif not facts.web_status_read:
        add(
            "web-container",
            CHECK_UNAVAILABLE,
            "could not read the web container status",
        )
    elif facts.web_status != "running":
        add(
            "web-container",
            CHECK_FAILED,
            f"web container status is {facts.web_status!r}, want running",
        )
    else:
        add("web-container", CHECK_OK, "web container is running")

    if facts.exists and facts.deployed_read and facts.deployed:
        expected = facts.expected_port_map
        if app.port <= 0 or not expected:
            add(
                "port-mapping",
                CHECK_MISMATCH,
                "no recorded port to compare with the provider port map",
            )
        elif not facts.port_map_read:
            add(
                "port-mapping",
                CHECK_UNAVAILABLE,
                "could not read the provider port map",
            )
        elif (
            len(facts.port_map_entries) == 1
            and facts.port_map_entries[0] == expected
        ):
            add("port-mapping", CHECK_OK, "provider port map is exactly " + expected)
        else:
            add(
                "port-mapping",
                CHECK_MISMATCH,
                f"provider port map "
                f"[{_bounded_entries(facts.port_map_entries)}] is not exactly "
                f"[{expected}]",
            )

    if facts.exists:
        if facts.routing_state == ROUTING_VERIFIED:
            add(
                "private-routing",
                CHECK_OK,
                "loopback listener, port map and sockets verified",
            )
        elif facts.routing_state == ROUTING_PENDING:
            add(
                "private-routing",
                CHECK_PENDING,
                "private routing is not applied yet",
            )
        elif facts.routing_state == ROUTING_FAILED:
            add(
                "private-routing",
                CHECK_FAILED,
                "private routing verification failed: "
                + _first_line(facts.routing),
            )
        else:
            add(
                "private-routing",
                CHECK_UNAVAILABLE,
                "private routing state is unknown",
            )

        if facts.health_state == HEALTH_OK:
            add("health", CHECK_OK, "private health probe succeeded")
        elif facts.health_state == HEALTH_FAILED:
            add(
                "health",
                CHECK_FAILED,
                "private health probe failed; this proves readiness only and "
                "is not evidence of an application defect",
            )
        else:
            add(
                "health",
                CHECK_PENDING,
                "no private health result because routing was not verified",
            )

    _add_runtime_identity_check(add, app, facts, supported)


def _add_runtime_identity_check(
    add,
    app: models.App,
    facts: InspectResult,
    supported: bool,
) -> None:
    running = facts.exists and (
        (facts.deployed_read and facts.deployed)
        or (facts.processes_read and facts.processes > 0)
    )
    if app.active_version <= 0:
        if not running:
            add(
                "runtime-identity",
                CHECK_PENDING,
                "no active release is serving yet",
            )
        else:
            add(
                "runtime-identity",
                CHECK_UNVERIFIED,
                "no verified active release is recorded; the running image "
                "identity cannot be certified",
            )
        return
    if not supported:
        add(
            "runtime-identity",
            CHECK_UNVERIFIED,
            "the recorded active release has no canonical immutable source "
            "digest",
        )
        return
    if not facts.identity_read:
        add(
            "runtime-identity",
            CHECK_UNVERIFIED,
            "the serving image identity could not be read; the active release "
            "is not certified",
        )
        return

    state = facts.identity_state
    if state == IDENTITY_VERIFIED:
        if app.active_image_id and facts.image_id != app.active_image_id:
            add(
                "runtime-identity",
                CHECK_MISMATCH,
                f"serving image id {facts.image_id} does not match the "
                f"recorded active image {app.active_image_id}",
            )
            return
        if (
            app.active_container_id
            and facts.container_id != app.active_container_id
        ):
            add(
                "runtime-identity",
                CHECK_MISMATCH,
                f"serving container id {facts.container_id} does not match the "
                f"recorded active container {app.active_container_id}",
            )
            return
        add(
            "runtime-identity",
            CHECK_OK,
            f"serving image identity matches the recorded active release "
            f"{app.active_version}",
        )
    elif state == IDENTITY_MISMATCH:
        add(
            "runtime-identity",
            CHECK_MISMATCH,
            "the serving image does not match the recorded active release: "
            + facts.identity_detail,
        )
    elif state == IDENTITY_UNVERIFIED:
        add(
            "runtime-identity",
            CHECK_UNVERIFIED,
            "the serving image has no Easley source identity labels",
        )
    elif state in (IDENTITY_UNAVAILABLE, IDENTITY_UNKNOWN, ""):
        add(
            "runtime-identity",
            CHECK_UNAVAILABLE,
            "the serving image identity could not be read",
        )
    else:
        add(
            "runtime-identity",
            CHECK_UNAVAILABLE,
            f"unexpected serving identity state {state!r}",
        )


def _summarize(checks: list[dict[str, str]]) -> tuple[str, int]:
    maximum = 0
    problems = 0
    for check in checks:
        severity = _severity(check["status"])
        maximum = max(maximum, severity)
        if severity >= 2:
            problems += 1
    if maximum >= 4:
        return RESULT_FAILED, problems
    if maximum >= 3:
        return RESULT_MISMATCH, problems
    if maximum >= 2:
        return RESULT_UNVERIFIED, problems
    if maximum >= 1:
        return RESULT_PENDING, problems
    return RESULT_OK, problems


def _severity(status: str) -> int:
    if status in (CHECK_FAILED, CHECK_UNAVAILABLE):
        return 4
    if status == CHECK_MISMATCH:
        return 3
    if status == CHECK_UNVERIFIED:
        return 2
    if status == CHECK_PENDING:
        return 1
    return 0


def _app_view(app: models.App) -> dict[str, object]:
    view: dict[str, object] = {
        "id": app.id,
        "workspace_id": app.workspace_id,
        "creator_id": app.creator_id,
        "name": app.name,
        "public": bool(app.public),
        "current_version": app.current_version,
        "desired": app.desired,
        "state": app.state,
        "control_revision": app.control_revision,
        "created_at": _rfc3339(app.created_at),
        "updated_at": _rfc3339(app.updated_at),
    }
    _put(view, "origin", app.origin)
    _put(view, "digest", app.digest)
    _put(view, "port", app.port)
    _put(view, "provider_handle", app.provider_handle)
    _put(view, "runtime_outcome", app.runtime_outcome)
    _put(view, "runtime_detail", app.runtime_detail)
    _put(view, "deleted_at", _rfc3339(app.deleted_at))
    return view


def _revision_view(revision: models.AppRevision) -> dict[str, object]:
    return {
        "version": revision.version,
        "digest": revision.digest,
        "size_bytes": revision.size_bytes,
        "snapshot_ref": revision.snapshot_ref,
        "source_state": revision.source_state,
        "created_at": _rfc3339(revision.created_at),
    }


def _operator_operation_view(
    operation: models.AppOperation,
) -> dict[str, object]:
    view: dict[str, object] = {
        "id": operation.id,
        "app_id": operation.app_id,
        "kind": operation.kind,
        "state": operation.state,
        "detail": operation.detail,
    }
    _put(view, "stage", operation.stage)
    _put(view, "source_version", operation.source_version)
    _put(view, "created_at", _rfc3339(operation.created_at))
    return view


def _operator_log_view(operation: models.AppOperation) -> dict[str, object]:
    view: dict[str, object] = {
        "id": operation.id,
        "app_id": operation.app_id,
        "kind": operation.kind,
        "state": operation.state,
        "detail": operation.detail,
    }
    _put(view, "stage", operation.stage)
    _put(view, "logs", operation.logs)
    stages = _raw_stages(operation.stages)
    if stages:
        view["stages"] = stages
    return view


def _raw_stages(raw: str) -> list[dict[str, object]]:
    try:
        values = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(values, list):
        return []
    stages: list[dict[str, object]] = []
    for value in values:
        if not isinstance(value, dict):
            continue
        stage: dict[str, object] = {
            "name": str(value.get("name", "")),
            "started_at": str(
                value.get("started_at") or "0001-01-01T00:00:00Z"
            ),
            "duration_ms": _int(value.get("duration_ms", 0)),
            "outcome": str(value.get("outcome", "")),
        }
        finished = value.get("finished_at")
        if isinstance(finished, str) and finished:
            stage["finished_at"] = finished
        stages.append(stage)
    return stages


def _runtime_identity_view(app: models.App) -> dict[str, object]:
    view: dict[str, object] = {
        "active": _release_identity(
            app.id,
            app.active_version,
            app.active_digest,
            app.active_image_id,
            app.active_container_id,
        ),
        "observed": _release_identity(
            app.id,
            app.observed_version,
            app.observed_digest,
            app.observed_image_id,
            app.observed_container_id,
        ),
    }
    _put(view, "outcome", app.runtime_outcome)
    _put(view, "detail", app.runtime_detail)
    _put(view, "updated_at", _rfc3339(app.runtime_updated_at))
    return view


def _release_identity(
    app_id: str,
    version: int,
    digest: str,
    image_id: str,
    container_id: str,
) -> dict[str, object]:
    view: dict[str, object] = {"app_id": app_id}
    _put(view, "source_version", version)
    _put(view, "source_digest", digest)
    _put(view, "image_id", image_id)
    _put(view, "container_id", container_id)
    return view


def _selected_operation(
    session: Session,
    app: models.App,
    operation_id: int,
    *,
    include_create: bool,
) -> models.AppOperation | None:
    if operation_id > 0:
        operation = session.get(models.AppOperation, operation_id)
        if operation is None or operation.app_id != app.id:
            return None
        return operation
    return _latest_operation(session, app.id, include_create=include_create)


def _latest_operation(
    session: Session, app_id: str, *, include_create: bool
) -> models.AppOperation | None:
    query = select(models.AppOperation).where(
        models.AppOperation.app_id == app_id
    )
    if not include_create:
        query = query.where(models.AppOperation.kind != OPERATION_CREATE)
    return session.scalars(
        query.order_by(models.AppOperation.id.desc()).limit(1)
    ).first()


def _live_app(session: Session, app_id: str) -> models.App:
    app = session.get(models.App, app_id)
    if app is None:
        raise DiagnosticsError(f"app {app_id} not found")
    if app.deleted_at is not None:
        raise DiagnosticsError(f"app {app_id} was deleted")
    return app


def _public_operation_view(
    operation: models.AppOperation,
) -> dict[str, object]:
    from ..api_routes import _operation_view

    return _operation_view(operation)


def _inspection_provider(
    config: Config, runner: CommandRunner | None
) -> Dokku:
    command_runner = runner or ProcessRunner()
    return Dokku(
        command_runner,
        health=probe_loopback,
        network_policy=NetworkPolicy(command_runner).ensure_for_workspace,
        bounds=ResourceBounds(
            cpus=config.app_bounds.cpu,
            memory=config.app_bounds.memory,
            pids=config.app_bounds.pids,
            storage=config.app_bounds.storage,
        ),
    )


def _manifest_runtime(raw: str) -> tuple[int, str]:
    try:
        runtime = parse(raw).runtime
    except (ManifestError, TypeError):
        return 0, ""
    return runtime.port, runtime.health_path


def _canonical_digest(digest: str) -> bool:
    return (
        len(digest) == 64
        and all(character in "0123456789abcdef" for character in digest)
    )


def _bounded_entries(entries: tuple[str, ...]) -> str:
    if len(entries) <= MAX_LISTED_ENTRIES:
        return " ".join(entries)
    listed = " ".join(entries[:MAX_LISTED_ENTRIES])
    return f"{listed} (+{len(entries) - MAX_LISTED_ENTRIES} more)"


def _clamp(value: str) -> str:
    text = (value or "").strip()
    encoded = text.encode("utf-8", "replace")
    if len(encoded) > DIAGNOSTIC_BYTE_LIMIT:
        encoded = encoded[-DIAGNOSTIC_BYTE_LIMIT:]
    return encoded.decode("utf-8", "replace")


def _first_line(value: str) -> str:
    text = (value or "").strip()
    if "\n" in text:
        text = text.split("\n", 1)[0]
    return _clamp(text)


def _rfc3339(value: str | None) -> str:
    if not value:
        return ""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return value
    if moment.tzinfo is None or moment.utcoffset() is None:
        moment = moment.replace(tzinfo=UTC)
    moment = moment.astimezone(UTC).replace(microsecond=0)
    return moment.isoformat().replace("+00:00", "Z")


def _int(value: object) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _put(view: dict[str, object], key: str, value: object) -> None:
    if value:
        view[key] = value


def _require_app_id(command: str, app_id: str) -> str:
    value = (app_id or "").strip()
    if not value:
        raise DiagnosticsError(f"{command}: -app is required (the opaque app ID)")
    if not valid_app_id(value):
        raise DiagnosticsError(
            f"{command}: -app {value!r} is not a valid app ID"
        )
    return value


def _provider_app(app: models.App) -> str:
    try:
        provider_app = resolve_provider_app(app.provider_handle)
        require_app_handle(app.id, provider_app)
    except Exception as exc:
        raise DiagnosticsError(f"logs: {exc}") from exc
    return provider_app


def _stream_logs(
    runner: CommandRunner,
    args: list[str],
    sink: BinaryIO,
    *,
    cancel: Event | None,
    timeout: float | None,
) -> CommandResult:
    try:
        return runner.stream(
            ("dokku", *args),
            stdout=sink,
            stderr=sink,
            timeout=timeout,
            cancel=cancel,
        )
    except (OSError, ValueError) as exc:
        raise DiagnosticsError(f"logs: {exc}") from exc
    except Exception as exc:
        raise DiagnosticsError(
            f"logs: provider command failed: {type(exc).__name__}"
        ) from exc


def _raise_stream_failure(
    result: CommandResult, *, allow_cancel: Event | None
) -> None:
    if result.ok:
        return
    if (
        result.cancelled
        and allow_cancel is not None
        and allow_cancel.is_set()
    ):
        return
    detail = result.stderr.decode("utf-8", "replace").strip()
    suffix = f" ({_clamp(detail)})" if detail else ""
    if result.timed_out:
        reason = "timed out"
    elif result.cancelled:
        reason = "was cancelled"
    else:
        reason = f"exited with status {result.returncode}"
    raise DiagnosticsError(f"logs: runtime command {reason}{suffix}")


class _TailSink:
    """Keep the most recent bytes written by a provider command."""

    __slots__ = ("_data", "_limit")

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._data = bytearray()

    def write(self, chunk: bytes) -> int:
        if not chunk:
            return 0
        if len(chunk) >= self._limit:
            self._data = bytearray(chunk[-self._limit:])
        else:
            overflow = len(self._data) + len(chunk) - self._limit
            if overflow > 0:
                del self._data[:overflow]
            self._data.extend(chunk)
        return len(chunk)

    def flush(self) -> None:
        return None

    def data(self) -> bytes:
        return bytes(self._data)


@contextmanager
def _cancel_scope(
    cancel: Event | None, timeout: float | None
) -> Iterator[Event | None]:
    if cancel is None and timeout is None:
        yield None
        return
    if timeout is None:
        yield cancel
        return
    event = Event()
    timer = threading.Timer(timeout, event.set)
    timer.daemon = True
    timer.start()
    stop = Event()
    relay: threading.Thread | None = None
    if cancel is not None:
        def watch() -> None:
            while not stop.is_set():
                if cancel.wait(0.05):
                    event.set()
                    return
                if event.wait(0.05):
                    return

        relay = threading.Thread(target=watch, daemon=True)
        relay.start()
    try:
        yield event
    finally:
        stop.set()
        timer.cancel()
        if relay is not None:
            relay.join(timeout=1.0)
