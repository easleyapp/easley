"""Claim persisted deployment work and fence activation against newer intent."""

import json
from collections.abc import Callable, Collection
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Event
from typing import Protocol

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..audit import record_history
from ..identity.credentials import stamp, utcnow
from ..store.database import Database
from ..store.models import App, AppOperation, AppRevision, User
from .catalog import revoke_deleted_app_access

_BUILD_KINDS = ("deploy", "retry", "start")
_KINDS = (*_BUILD_KINDS, "stop", "delete")
_CLEANUP_STAGES = ("provider-removed", "files-removed")
_STAGE_LIMIT = 32


@dataclass(frozen=True, slots=True)
class QueuedWork:
    id: int
    app_id: str
    kind: str


@dataclass(frozen=True, slots=True)
class Build:
    app_id: str
    workspace_id: int
    operation_id: int
    provider_handle: str
    origin: str
    version: int
    digest: str
    snapshot: Path
    manifest: str
    before_stage: Callable[[str], None]


@dataclass(frozen=True, slots=True)
class VerifiedRelease:
    app_id: str
    version: int
    digest: str
    image_id: str
    container_id: str
    port: int


class DeployInterrupted(RuntimeError):
    """Provider could not deploy, and may have proved a prior release still serves."""

    def __init__(self, previous: VerifiedRelease | None = None) -> None:
        super().__init__("The app release could not be verified.")
        self.previous = previous


class Provider(Protocol):
    def deploy(self, work: Build, cancel: Event) -> VerifiedRelease: ...

    def start(self, work: Build, cancel: Event) -> VerifiedRelease: ...

    def stop(self, app: App, cancel: Event) -> None: ...

    def delete(self, app: App, cancel: Event) -> None: ...


@dataclass(frozen=True, slots=True)
class _Claim:
    operation: AppOperation
    app: App
    revision: AppRevision | None


Lock = Callable[[str, Event], AbstractContextManager[None]]
TryLock = Callable[[str], AbstractContextManager[None] | None]
Snapshot = Callable[[AppRevision], Path]
DeleteStorage = Callable[[App, Event], None]


class Executor:
    """Run a queued operation under its existing cross-process runtime lock."""

    def __init__(
        self,
        database: Database,
        provider: Provider,
        runtime_lock: Lock,
        verified_snapshot: Snapshot,
        *,
        delete_storage: DeleteStorage,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self._database = database
        self._provider = provider
        self._runtime_lock = runtime_lock
        self._verified_snapshot = verified_snapshot
        self._delete_storage = delete_storage
        self._now = now

    def queued(self, limit: int, *, exclude_apps: Collection[str] = ()) -> list[QueuedWork]:
        if limit < 1:
            raise ValueError("Deployment queue limit must be positive")
        query = (
            select(AppOperation.id, AppOperation.app_id, AppOperation.kind)
            .where(AppOperation.state == "queued", AppOperation.kind.in_(_KINDS))
        )
        if exclude_apps:
            query = query.where(AppOperation.app_id.not_in(exclude_apps))
        with self._database.read() as session:
            rows = session.execute(query.order_by(AppOperation.id).limit(limit))
            return [QueuedWork(*row) for row in rows]

    def superseded(self, work_ids: Collection[int]) -> set[int]:
        """Identify in-flight attempts fenced by newer source or lifecycle intent."""
        if not work_ids:
            return set()
        with self._database.read() as session:
            rows = session.execute(
                select(AppOperation, App)
                .join(App, App.id == AppOperation.app_id)
                .where(AppOperation.id.in_(work_ids))
            )
            current_ids = {
                operation.id
                for operation, app in rows
                if operation.state in ("queued", "running") and self._current(operation, app)
            }
        return set(work_ids) - current_ids

    def recover_abandoned(self, try_runtime_lock: TryLock) -> None:
        """Recover only claims whose runtime lock is free."""
        with self._database.read() as session:
            running_apps = tuple(session.scalars(
                select(AppOperation.app_id)
                .where(AppOperation.state == "running", AppOperation.kind.in_(_KINDS))
                .distinct()
            ))
        for app_id in running_apps:
            lock = try_runtime_lock(app_id)
            if lock is None:
                continue
            with lock, self._database.write() as session:
                app = session.get(App, app_id)
                operations = session.scalars(
                    select(AppOperation)
                    .where(
                        AppOperation.app_id == app_id,
                        AppOperation.state == "running",
                        AppOperation.kind.in_(_KINDS),
                    )
                    .order_by(AppOperation.id)
                )
                moment = self._now()
                now = stamp(moment)
                for operation in operations:
                    if app is None or not self._current(operation, app):
                        self._end(session, operation, "skipped", moment)
                    elif operation.kind in ("deploy", "retry"):
                        if operation.stage not in (
                            "capacity", "validate", "configure", "prepare", "package", "source",
                        ):
                            app.runtime_outcome = "unknown"
                            app.runtime_detail = "The previous deployment was interrupted"
                            app.runtime_updated_at = now
                        self._end(session, operation, "failed", moment)
                    elif operation.kind in ("start", "stop", "delete"):
                        operation.state = "queued"
                        operation.updated_at = now

    def run(self, operation_id: int, cancel: Event) -> None:
        if cancel.is_set():
            return
        with self._database.read() as session:
            queued = session.get(AppOperation, operation_id)
            if queued is None or queued.state != "queued" or queued.kind not in _KINDS:
                return
            app_id = queued.app_id
        with self._runtime_lock(app_id, cancel):
            if cancel.is_set():
                return
            claim = self._claim(operation_id)
            if claim is None:
                return
            try:
                release = self._execute(claim, cancel)
            except DeployInterrupted as error:
                self._finish(
                    claim, error.previous, "cancelled" if cancel.is_set() else "failed",
                    uncertain=True,
                )
                raise
            except Exception:
                self._finish(claim, None, "cancelled" if cancel.is_set() else "failed")
                raise
            self._finish(claim, release, "cancelled" if cancel.is_set() else "completed")

    def _claim(self, operation_id: int) -> _Claim | None:
        moment = self._now()
        now = stamp(moment)
        with self._database.write() as session:
            operation = session.get(AppOperation, operation_id)
            if operation is None or operation.state != "queued":
                return None
            app = session.get(App, operation.app_id)
            member = session.get(User, operation.actor_id)
            if (
                app is None or not self._current(operation, app)
                or member is None or member.workspace_id != operation.workspace_id
                or (operation.kind != "deploy" and app.creator_id != member.id)
            ):
                self._end(session, operation, "skipped", moment)
                return None
            revision = None
            if operation.kind in _BUILD_KINDS:
                revision = session.get(AppRevision, (app.id, operation.source_version))
                if (
                    revision is None or revision.digest != app.digest
                    or revision.source_state != "available"
                ):
                    self._end(session, operation, "failed", moment)
                    if operation.kind == "start":
                        app.state = "failed"
                        app.desired = "stopped"
                        app.lifecycle_stage = "failed"
                        app.updated_at = now
                    return None
            operation.state = "running"
            operation.started_at = now
            operation.updated_at = now
            self._start_stage(operation, "package" if revision else operation.kind, now)
            return _Claim(operation, app, revision)

    def _execute(self, claim: _Claim, cancel: Event) -> VerifiedRelease | None:
        operation, app, revision = claim.operation, claim.app, claim.revision
        if revision is not None:
            snapshot = self._verified_snapshot(revision)
            self._stage(claim, "configure", cancel)
            work = Build(
                app.id, app.workspace_id, operation.id, app.provider_handle, app.origin,
                revision.version, revision.digest, snapshot, revision.manifest_json,
                lambda stage: self._stage(claim, stage, cancel),
            )
            if operation.kind == "start":
                return self._provider.start(work, cancel)
            return self._provider.deploy(work, cancel)
        if operation.kind == "stop":
            self._provider.stop(app, cancel)
        else:
            if app.lifecycle_stage not in _CLEANUP_STAGES:
                self._provider.delete(app, cancel)
                self._stage(claim, "provider-removed", cancel)
            if app.lifecycle_stage != "files-removed":
                self._delete_storage(app, cancel)
                self._stage(claim, "files-removed", cancel)
        return None

    def _stage(self, claim: _Claim, stage: str, cancel: Event) -> None:
        if cancel.is_set():
            raise DeployInterrupted()
        now = stamp(self._now())
        with self._database.write() as session:
            app = session.get(App, claim.app.id)
            operation = session.get(AppOperation, claim.operation.id)
            if (
                app is None or operation is None or operation.state != "running"
                or not self._current(operation, app)
            ):
                raise DeployInterrupted()
            self._start_stage(operation, stage, now)
            if stage == "deploy":
                app.runtime_outcome = "unknown"
                app.runtime_detail = "Deployment verification pending"
                app.runtime_updated_at = now
            if operation.kind == "delete" and stage in _CLEANUP_STAGES:
                app.lifecycle_stage = stage
                app.updated_at = now

    @staticmethod
    def _current(operation: AppOperation, app: App) -> bool:
        if app.deleted_at is not None or app.workspace_id != operation.workspace_id:
            return False
        if operation.kind in _BUILD_KINDS:
            return (
                app.desired == "running"
                and app.current_version == operation.source_version
                and (
                    app.state == "running"
                    if operation.kind != "start"
                    else app.state == "starting"
                    and app.lifecycle_action_id == operation.id
                    and app.control_revision == operation.control_revision
                )
            )
        return (
            app.lifecycle_action_id == operation.id
            and app.control_revision == operation.control_revision
            and (
                app.desired == "stopped" and app.state == "stopping"
                if operation.kind == "stop"
                else app.desired == "deleted" and app.state == "deleting"
            )
        )

    def _finish(
        self,
        claim: _Claim,
        release: VerifiedRelease | None,
        outcome: str,
        *,
        uncertain: bool = False,
    ) -> None:
        moment = self._now()
        now = stamp(moment)
        with self._database.write() as session:
            operation = session.get(AppOperation, claim.operation.id)
            app = session.get(App, claim.app.id)
            if operation is None or operation.state != "running":
                return
            if app is None or not self._current(operation, app):
                self._end(session, operation, "skipped", moment)
                return
            if outcome == "completed" and claim.revision is not None:
                if not self._verified(app, operation, release):
                    outcome = "failed"
                    app.runtime_outcome = "unknown"
                    app.runtime_detail = "Deployment verification failed"
                    app.runtime_updated_at = now
                else:
                    assert release is not None
                    app.active_version = release.version
                    app.active_digest = release.digest
                    app.active_image_id = release.image_id
                    app.active_container_id = release.container_id
                    app.port = release.port
                    app.observed_attempt_version = release.version
                    app.observed_version = release.version
                    app.observed_digest = release.digest
                    app.observed_image_id = release.image_id
                    app.observed_container_id = release.container_id
                    app.runtime_outcome = "verified"
                    app.runtime_detail = ""
                    app.runtime_updated_at = now
            elif (
                outcome == "failed"
                and operation.kind in ("deploy", "retry")
                and claim.app.runtime_outcome == "verified"
                and release is not None
                and release.app_id == app.id
                and release.version == app.active_version
                and release.digest == app.active_digest
                and release.image_id == app.active_image_id
                and release.container_id == app.active_container_id
                and release.port == app.port
            ):
                app.runtime_outcome = "verified"
                app.runtime_detail = ""
                app.runtime_updated_at = now
            elif uncertain and outcome == "failed" and claim.revision is not None:
                app.runtime_outcome = "unknown"
                app.runtime_detail = "Deployment verification failed"
                app.runtime_updated_at = now
            if operation.kind in ("start", "stop", "delete"):
                app.state = {
                    "start": "running", "stop": "stopped", "delete": "deleted",
                }[operation.kind] if outcome == "completed" else "failed"
                if app.lifecycle_stage not in _CLEANUP_STAGES:
                    app.lifecycle_stage = app.state
                if operation.kind == "start" and outcome != "completed":
                    app.desired = "stopped"
                if outcome == "completed" and operation.kind == "delete":
                    revoke_deleted_app_access(session, operation, moment, source="system")
                    session.execute(delete(AppRevision).where(AppRevision.app_id == app.id))
                    app.deleted_at = now
                    app.delete_outcome = "deleted"
                    app.active_version = app.observed_version = app.observed_attempt_version = 0
                    app.active_digest = app.observed_digest = ""
                    app.active_image_id = app.observed_image_id = ""
                    app.active_container_id = app.observed_container_id = ""
                    app.port = 0
                    app.runtime_outcome = "unavailable"
                    app.runtime_detail = "deleted"
                    app.runtime_updated_at = now
                elif operation.kind == "delete":
                    app.delete_outcome = "failed"
            app.updated_at = now
            self._end(session, operation, outcome, moment)

    @staticmethod
    def _verified(
        app: App, operation: AppOperation, release: VerifiedRelease | None
    ) -> bool:
        return (
            release is not None
            and release.app_id == app.id
            and release.version == operation.source_version == app.current_version
            and release.digest == app.digest
            and release.version >= max(app.active_version, app.observed_version)
            and bool(release.image_id and release.container_id)
            and 1024 <= release.port == app.port <= 65535
        )

    @classmethod
    def _end(
        cls, session: Session, operation: AppOperation, outcome: str, moment: datetime,
    ) -> None:
        now = stamp(moment)
        stages = cls._settle_stages(operation, outcome, now)
        operation.stages = json.dumps(stages, separators=(",", ":"))
        operation.state = outcome
        operation.stage = outcome
        operation.updated_at = now
        operation.finished_at = now
        member = session.get(User, operation.actor_id)
        if member is not None and member.workspace_id == operation.workspace_id:
            record_history(
                session, operation.workspace_id, member.id, f"app_{operation.kind}_finished", moment,
                detail=f"{operation.app_id}, operation {operation.id}",
                source="system", actor_type="system", outcome=outcome,
                app_id=operation.app_id, operation_id=operation.id,
                source_version=operation.source_version,
            )

    @classmethod
    def _start_stage(cls, operation: AppOperation, stage: str, now: str) -> None:
        if operation.stage == stage and operation.stages not in ("", "[]", "null"):
            return
        stages = cls._settle_stages(operation, "completed", now)
        stages.append({
            "name": stage, "started_at": now, "duration_ms": 0, "outcome": "running",
        })
        operation.stages = json.dumps(stages[-_STAGE_LIMIT:], separators=(",", ":"))
        operation.stage = stage
        operation.updated_at = now

    @staticmethod
    def _settle_stages(operation: AppOperation, outcome: str, now: str) -> list[dict]:
        try:
            stored = json.loads(operation.stages)
        except ValueError:
            return []
        if not isinstance(stored, list):
            return []
        stages = [stage for stage in stored[-_STAGE_LIMIT:] if isinstance(stage, dict)]
        for stage in stages:
            if stage.get("outcome") != "running":
                continue
            stage["outcome"] = "completed" if outcome == "completed" else "failed"
            stage["finished_at"] = now
            try:
                elapsed = datetime.fromisoformat(now) - datetime.fromisoformat(stage["started_at"])
                stage["duration_ms"] = max(0, int(elapsed.total_seconds() * 1000))
            except (KeyError, ValueError, TypeError):
                stage["duration_ms"] = 0
        return stages
