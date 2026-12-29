"""Repair private runtime networking for already settled running apps.

One reconciliation holds the app's shared runtime and source locks, closes
serving in a durable transaction, then asks the provider to restart only the
exact recorded image and container. Provider work is fenced against newer
source, lifecycle intent or queued operations. A failed or interrupted repair
leaves serving closed and records a resumable pending state; rerunning the
command proves the retained image again before reopening serving.

The function here never builds source, creates an app, changes secrets, starts
a stopped app or changes source, ownership or lifecycle intent. It runs no
provider command by itself: the operator entry point supplies a real runner,
and tests supply a fake one.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from threading import Event

from sqlalchemy import and_, func, or_, select

from ..config import Config
from ..identity.credentials import stamp, utcnow
from ..runtime.commands import CommandRunner, ProcessRunner
from ..runtime.dokku import (
    STATUS_RUNNING,
    DeployRequest,
    Dokku,
    NetworkMaintenanceRequest,
    ResourceBounds,
    SourceIdentity,
    valid_app_id,
)
from ..runtime.network import NetworkPolicy
from ..runtime.provider import probe_loopback
from ..source import locks
from ..source.manifest import ManifestError, parse
from ..store import models
from ..store.database import Database

NETWORK_MAINTENANCE_DETAIL = "private network maintenance pending"
"""Stored runtime detail that identifies an interrupted repair."""

MAINTENANCE_TIMEOUT = 20 * 60.0
"""Seconds one app's repair may wait for locks or provider work."""

_QUEUED_STATES = ("queued", "running")
_READY_RUNTIME = "verified"


class NetworkMaintenanceError(Exception):
    """One app's network repair was refused or left serving closed."""


@dataclass(frozen=True, slots=True)
class _Target:
    """The immutable recorded release and authority a repair is bound to."""

    id: str
    workspace_id: int
    creator_id: int
    origin: str
    provider_handle: str
    port: int
    control_revision: int
    desired: str
    state: str
    current_version: int
    digest: str
    active_version: int
    active_digest: str
    active_image_id: str
    active_container_id: str
    resume: bool = field(default=False, compare=False)


def reconcile_network(
    config: Config,
    *,
    app_id: str = "",
    all_running: bool = False,
    yes: bool = False,
    runner: CommandRunner | None = None,
    cancel: Event | None = None,
) -> list[str]:
    """Reconcile one explicit app or every settled verified running app.

    Exactly one of ``app_id`` and ``all_running`` is required, and ``yes`` must
    confirm the brief per-app interruption. Returns the app IDs reconciled in
    order. Stops at the first failure and raises with that app ID.
    """
    selected = (app_id or "").strip()
    if not yes or bool(selected) == all_running:
        raise NetworkMaintenanceError(
            "reconcile-network requires -yes and exactly one of -app <app-id> "
            "or -all-running"
        )
    if selected and not valid_app_id(selected):
        raise NetworkMaintenanceError(
            f"reconcile-network: -app {selected!r} is not a valid app ID"
        )

    database = Database(Path(config.db_path))
    try:
        ids = [selected] if selected else _all_running(database)
        provider = _provider(config, runner)
        manager = locks.Manager(locks.root(config.submissions_dir))
        completed: list[str] = []
        for identity in ids:
            try:
                _reconcile_one(
                    database,
                    provider,
                    manager,
                    identity,
                    cancel=cancel,
                )
            except Exception as exc:
                raise NetworkMaintenanceError(
                    f"reconcile-network {identity}: {exc}"
                ) from exc
            completed.append(identity)
        return completed
    finally:
        database.close()


def _all_running(database: Database) -> list[str]:
    pending = and_(
        models.App.runtime_outcome == "unknown",
        models.App.runtime_detail == NETWORK_MAINTENANCE_DETAIL,
    )
    with database.read() as session:
        return list(
            session.scalars(
                select(models.App.id)
                .where(
                    models.App.deleted_at.is_(None),
                    models.App.desired == "running",
                    models.App.state == "running",
                    models.App.current_version > 0,
                    or_(
                        models.App.runtime_outcome == _READY_RUNTIME,
                        pending,
                    ),
                )
                .order_by(models.App.workspace_id, models.App.name)
            )
        )


def _reconcile_one(
    database: Database,
    provider: Dokku,
    manager: locks.Manager,
    app_id: str,
    *,
    cancel: Event | None,
) -> None:
    with _cancel_scope(cancel, MAINTENANCE_TIMEOUT) as deadline:
        assert deadline is not None
        with _app_locks(manager, app_id, deadline):
            target = _begin(database, app_id, utcnow())
            manifest = _active_revision(database, target)
            container_port, health_path = _manifest_runtime(manifest)

            def observe(
                _stage: str, _output: str, _done: bool, _duration: float
            ) -> None:
                _check_fence(database, target)

            deploy = DeployRequest(
                app_id=target.id,
                provider_app=target.provider_handle,
                version=target.active_version,
                port=target.port,
                source_dir="",
                data_dir="",
                workspace_id=target.workspace_id,
                container_port=container_port,
                health_path=health_path,
                source_digest=target.active_digest,
                app_origin=target.origin,
                previous_image_id=target.active_image_id,
                previous_identity=SourceIdentity(
                    target.id,
                    target.active_version,
                    target.active_digest,
                    target.provider_handle,
                ),
                observe=observe,
            )
            result = provider.reconcile_running_network(
                NetworkMaintenanceRequest(
                    deploy=deploy,
                    container_id=target.active_container_id,
                    resume=target.resume,
                ),
                cancel=deadline,
            )
            if (
                result.status != STATUS_RUNNING
                or result.provider_app != target.provider_handle
                or result.source_version != target.active_version
                or result.source_digest != target.active_digest
                or result.image_id != target.active_image_id
                or not result.container_id
            ):
                raise NetworkMaintenanceError(
                    "network maintenance did not verify the recorded release; "
                    "serving remains closed"
                )
            _complete(database, target, result.container_id, utcnow())


def _begin(database: Database, app_id: str, now: datetime) -> _Target:
    with database.write() as session:
        app = session.get(models.App, app_id)
        if app is None:
            raise NetworkMaintenanceError(f"app {app_id} not found")
        _require_target(app)
        _check_operations(session, app_id)
        revision = session.get(
            models.AppRevision, (app_id, app.active_version)
        )
        if revision is None:
            raise NetworkMaintenanceError(
                "network maintenance requires the active source revision"
            )
        if revision.digest != app.active_digest:
            raise NetworkMaintenanceError(
                "network maintenance source revision changed"
            )
        target = _target(app)
        moment = stamp(now)
        app.runtime_outcome = "unknown"
        app.runtime_detail = NETWORK_MAINTENANCE_DETAIL
        app.runtime_updated_at = moment
        app.updated_at = moment
        return target


def _check_fence(database: Database, expected: _Target) -> None:
    with database.read() as session:
        app = session.get(models.App, expected.id)
        if app is None or not _same_target(expected, app) or not _pending(app):
            raise NetworkMaintenanceError(
                "network maintenance target changed; serving remains closed"
            )
        _check_operations(session, expected.id)


def _complete(
    database: Database,
    expected: _Target,
    container_id: str,
    now: datetime,
) -> None:
    if not container_id:
        raise NetworkMaintenanceError(
            "network maintenance did not return a serving container"
        )
    with database.write() as session:
        app = session.get(models.App, expected.id)
        if app is None or not _same_target(expected, app) or not _pending(app):
            raise NetworkMaintenanceError(
                "network maintenance target changed; serving remains closed"
            )
        _check_operations(session, expected.id)
        moment = stamp(now)
        app.active_container_id = container_id
        app.observed_attempt_version = expected.active_version
        app.observed_version = expected.active_version
        app.observed_digest = expected.active_digest
        app.observed_image_id = expected.active_image_id
        app.observed_container_id = container_id
        app.runtime_outcome = _READY_RUNTIME
        app.runtime_detail = ""
        app.runtime_updated_at = moment
        app.updated_at = moment


def _active_revision(database: Database, target: _Target) -> str:
    with database.read() as session:
        revision = session.get(
            models.AppRevision, (target.id, target.active_version)
        )
        if revision is None:
            raise NetworkMaintenanceError(
                "network maintenance requires the active source revision"
            )
        if revision.digest != target.active_digest:
            raise NetworkMaintenanceError(
                "network maintenance source revision changed"
            )
        return revision.manifest_json


def _require_target(app: models.App) -> None:
    if (
        app.deleted_at is not None
        or app.desired != "running"
        or app.state != "running"
    ):
        raise NetworkMaintenanceError(
            "network maintenance requires a settled verified current release"
        )
    if (
        app.current_version <= 0
        or app.active_version != app.current_version
        or app.active_digest != app.digest
        or not app.active_image_id
        or not app.active_container_id
    ):
        raise NetworkMaintenanceError(
            "network maintenance requires a settled verified current release"
        )
    if (
        app.observed_version > app.active_version
        or app.observed_attempt_version > app.active_version
    ):
        raise NetworkMaintenanceError(
            "network maintenance requires a settled verified current release"
        )
    if app.runtime_outcome != _READY_RUNTIME and not _pending(app):
        raise NetworkMaintenanceError(
            "network maintenance requires a settled verified current release"
        )


def _pending(app: models.App) -> bool:
    return (
        app.runtime_outcome == "unknown"
        and app.runtime_detail == NETWORK_MAINTENANCE_DETAIL
    )


def _check_operations(session, app_id: str) -> None:
    count = session.scalar(
        select(func.count())
        .select_from(models.AppOperation)
        .where(
            models.AppOperation.app_id == app_id,
            models.AppOperation.state.in_(_QUEUED_STATES),
        )
    )
    if count:
        raise NetworkMaintenanceError(
            "network maintenance requires no queued or running operation"
        )


def _target(app: models.App) -> _Target:
    return _Target(
        id=app.id,
        workspace_id=app.workspace_id,
        creator_id=app.creator_id,
        origin=app.origin,
        provider_handle=app.provider_handle,
        port=app.port,
        control_revision=app.control_revision,
        desired=app.desired,
        state=app.state,
        current_version=app.current_version,
        digest=app.digest,
        active_version=app.active_version,
        active_digest=app.active_digest,
        active_image_id=app.active_image_id,
        active_container_id=app.active_container_id,
        resume=_pending(app),
    )


def _same_target(expected: _Target, app: models.App) -> bool:
    return _target(app) == expected


def _manifest_runtime(raw: str) -> tuple[int, str]:
    try:
        runtime = parse(raw).runtime
    except (ManifestError, TypeError):
        return 0, ""
    return runtime.port, runtime.health_path


def _provider(config: Config, runner: CommandRunner | None) -> Dokku:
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


@contextmanager
def _app_locks(
    manager: locks.Manager, app_id: str, cancel: Event
) -> Iterator[None]:
    runtime = manager.acquire(
        locks.runtime_key(app_id),
        timeout=MAINTENANCE_TIMEOUT,
        cancel=cancel,
    )
    source = None
    try:
        source = manager.acquire(
            locks.source_key(app_id),
            timeout=MAINTENANCE_TIMEOUT,
            cancel=cancel,
        )
        yield
    finally:
        if source is not None:
            source.release()
        runtime.release()


@contextmanager
def _cancel_scope(
    cancel: Event | None, timeout: float
) -> Iterator[Event | None]:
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
