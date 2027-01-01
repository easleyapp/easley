"""Open source storage and recover app work before accepting requests."""

import logging
import os
import shutil
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Event

from ..config import Config
from ..runtime.commands import ProcessRunner
from ..runtime.provider import RuntimeProvider
from ..source import gitstore, locks
from ..store.database import Database
from ..store.models import App
from .catalog import Actor
from .executor import Executor, Provider
from .history import HistoryService
from .publication import PublicationLimits, PublicationService, PublishRequest, PublishResult
from .submissions import (
    KIND_INLINE,
    MODE_INCREMENTAL,
    VERSION_CONFLICT,
    BeginRequest,
    BeginResult,
    StageFile,
    SubmissionActor,
    SubmissionError,
    SubmissionService,
)

_LOG = logging.getLogger(__name__)


@dataclass(slots=True)
class Hosting:
    submissions: SubmissionService
    publication: PublicationService
    executor: Executor
    history: HistoryService

    def begin(self, actor: Actor, request: BeginRequest) -> BeginResult:
        """Stage the exact current base when beginning an incremental edit."""
        def base_source() -> tuple[tuple[StageFile, ...], str]:
            view = self.history.current_editable(actor, request.app_id, source_lock_held=True)
            if view.version != request.base_version:
                raise SubmissionError(VERSION_CONFLICT, "The app changed while the update was starting.")
            return tuple(StageFile(file.path, file.content) for file in view.files), view.digest

        return self.submissions.begin(
            self._submission_actor(actor),
            request,
            initial_source=base_source if request.mode == MODE_INCREMENTAL else None,
        )

    def restore(
        self,
        actor: Actor,
        app_id: str,
        version: int,
        base_version: int,
        request_id: str,
        request_created_at: datetime | str,
    ) -> PublishResult:
        """Stage the selected revision and publish it with the original request identity."""
        if version <= 0 or base_version < 0:
            raise SubmissionError("invalid_request", "A positive version and nonnegative base_version are required.")
        sub_actor = self._submission_actor(actor)

        def restore_source() -> tuple[tuple[StageFile, ...], str]:
            view = self.history.editable_revision(actor, app_id, version, source_lock_held=True)
            return tuple(StageFile(file.path, file.content) for file in view.files), view.digest

        submission = self.submissions.begin(
            sub_actor,
            BeginRequest(app_id, base_version, request_id, request_created_at, kind=KIND_INLINE),
            initial_source=restore_source,
            restore_version=version,
        )
        return self.publication.publish(
            sub_actor,
            PublishRequest(submission.operation_id, submission.revision, request_id, version),
        )

    @staticmethod
    def _submission_actor(actor: Actor) -> SubmissionActor:
        return SubmissionActor(
            actor.workspace_id, actor.user_id, actor.can_manage, actor.operator,
            audit_source=actor.audit_source,
        )

    def maintain_source(self) -> None:
        """Resolve interrupted publications before reclaiming staged payload."""
        report = self.publication.reconcile()
        if report.errors:
            _LOG.warning("Source recovery needs another pass: %d submissions", len(report.errors))
        self.submissions.maintain_staging()
        self.submissions.run_cleanup()


def prepare_hosting(
    database: Database, config: Config, *, provider: Provider | None = None,
) -> Hosting:
    """Use the installed source, data and lock roots and recover pending work."""
    sources = Path(config.sources_dir).absolute()
    data = Path(config.data_dir).absolute()
    staging = Path(config.submissions_dir).absolute()
    for root in (sources, data, staging):
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise OSError("Easley storage root must be a real directory")

    lock_root = staging / "locks"
    manager = locks.Manager(lock_root)
    git = gitstore.Store(sources)
    submissions = SubmissionService(database, staging, limits=config.source_submission)
    publication = PublicationService(
        database,
        sources,
        git=git,
        limits=PublicationLimits.from_source_limits(config.source_submission),
        lock_root=lock_root,
        source_assembler=submissions.assemble_for_publication,
    )

    executor = runtime_executor(
        database,
        provider or RuntimeProvider(database, config, ProcessRunner()),
        manager, publication, sources, data,
    )
    history = HistoryService(database, sources, git=git, limits=config.source_submission, lock_root=lock_root)
    hosting = Hosting(submissions, publication, executor, history)
    hosting.maintain_source()
    executor.recover_abandoned(lambda app_id: manager.try_acquire(locks.runtime_key(app_id)))
    return hosting


def runtime_executor(
    database: Database, provider: Provider, manager: locks.Manager,
    publication: PublicationService, sources: Path, data: Path,
) -> Executor:
    """Use the same runtime locks and storage cleanup in the server and recovery CLI."""
    def delete_storage(app: App, cancel: Event) -> None:
        if not gitstore.valid_app_id(app.id):
            raise ValueError("Expected an immutable app ID for storage removal")
        with manager.acquire(locks.source_key(app.id), cancel=cancel):
            for root in (sources, data):
                if cancel.is_set():
                    return
                _remove_app_directory(root, app.id)

    return Executor(
        database, provider,
        lambda app_id, cancel: manager.acquire(locks.runtime_key(app_id), cancel=cancel),
        publication.verified_snapshot, delete_storage=delete_storage,
    )


def _remove_app_directory(root: Path, app_id: str) -> None:
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            child = os.stat(app_id, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(child.st_mode):
            raise OSError("App storage is not a real directory")
        shutil.rmtree(app_id, dir_fd=descriptor)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
