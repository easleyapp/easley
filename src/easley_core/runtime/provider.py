"""Connect the durable executor to the Dokku adapter."""

import asyncio
from pathlib import Path
from threading import Event
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select

from ..apps.executor import Build, DeployInterrupted, VerifiedRelease
from ..config import Config
from ..identity.credentials import stamp, utcnow
from ..source.manifest import parse
from ..store.database import Database
from ..store.models import App
from .commands import CommandRunner
from .dokku import (
    CUTOVER_SWITCHED,
    STATUS_RUNNING,
    DeployFailure,
    DeployRequest,
    DeployResult,
    Dokku,
    LifecycleRequest,
    ProviderError,
    ResourceBounds,
    ReuseUnavailable,
    ReuseUnverified,
    SourceIdentity,
    prepare_handle,
)
from .network import NetworkPolicy


def probe_loopback(url: str, timeout: float) -> None:
    """Verify a candidate health path without following redirects."""
    endpoint = urlsplit(url)
    if (
        endpoint.scheme != "http" or endpoint.hostname != "127.0.0.1"
        or endpoint.port is None or not 1024 <= endpoint.port <= 65535
        or endpoint.username is not None or endpoint.query or endpoint.fragment
    ):
        raise ProviderError("Runtime probe requires an app's loopback listener")
    async def request() -> None:
        async with (
            asyncio.timeout(timeout),
            httpx.AsyncClient(trust_env=False, follow_redirects=False) as client,
            client.stream("GET", url) as response,
        ):
            if response.status_code >= 400:
                raise ProviderError("App health check did not succeed")

    asyncio.run(request())


class RuntimeProvider:
    def __init__(
        self, database: Database, config: Config, runner: CommandRunner, *,
        dokku: Dokku | None = None,
    ) -> None:
        self._database = database
        self._config = config
        self._dokku = dokku or Dokku(
            runner,
            health=probe_loopback,
            network_policy=NetworkPolicy(runner).ensure_for_workspace,
            bounds=ResourceBounds(
                cpus=config.app_bounds.cpu,
                memory=config.app_bounds.memory,
                pids=config.app_bounds.pids,
                storage=config.app_bounds.storage,
            ),
        )

    def _deployment(self, work: Build) -> DeployRequest:
        manifest = parse(work.manifest)

        def observe(stage: str, _output: str, done: bool, _duration: float) -> None:
            if not done:
                work.before_stage(stage)

        with self._database.write() as session:
            app = session.get(App, work.app_id)
            if (
                app is None or app.deleted_at is not None or app.desired != "running"
                or app.current_version != work.version or app.digest != work.digest
            ):
                raise ProviderError("Deployment no longer targets the accepted app source")
            if not app.provider_handle:
                app.provider_handle = prepare_handle(app.id)
            if not app.port:
                used = set(session.scalars(select(App.port).where(App.port != 0)))
                _, _, control_port = self._config.listen_http.rpartition(":")
                if control_port.isdecimal():
                    used.add(int(control_port))
                app.port = next(
                    (
                        port for port in range(
                            max(1024, self._config.worker_port_min),
                            min(65535, self._config.worker_port_max) + 1,
                        )
                        if port not in used
                    ),
                    0,
                )
                if not app.port:
                    raise ProviderError("No local app port is available")
            if not 1024 <= app.port <= 65535:
                raise ProviderError("The stored app port is invalid")
            app.updated_at = stamp(utcnow())
            previous = (
                SourceIdentity(app.id, app.active_version, app.active_digest, app.provider_handle)
                if app.active_version and app.active_digest
                else None
            )
            request = DeployRequest(
                app_id=work.app_id,
                provider_app=app.provider_handle,
                version=work.version,
                port=app.port,
                source_dir=work.snapshot,
                data_dir=Path(self._config.data_dir).absolute() / work.app_id,
                workspace_id=work.workspace_id,
                container_port=manifest.runtime.port,
                health_path=manifest.runtime.health_path,
                source_digest=work.digest,
                app_origin=work.origin,
                attempt_id=work.operation_id,
                previous_image_id=app.active_image_id,
                previous_identity=previous,
                observe=observe,
            )
        return request

    def deploy(self, work: Build, cancel: Event) -> VerifiedRelease:
        return self._deploy_request(self._deployment(work), cancel)

    def _deploy_request(
        self, request: DeployRequest, cancel: Event, *, for_start: bool = False
    ) -> VerifiedRelease:
        try:
            result = self._dokku.deploy(request, cancel=cancel, for_start=for_start)
        except DeployFailure as exc:
            old = exc.observed
            previous = (
                VerifiedRelease(
                    old.app_id, old.source_version, old.source_digest,
                    old.image_id, old.container_id, request.port,
                )
                if not exc.post_cutover and old.read and old.web_containers == 1
                else None
            )
            raise DeployInterrupted(previous) from exc
        return self._verified_release(request, result)

    def start(self, work: Build, cancel: Event) -> VerifiedRelease:
        request = self._deployment(work)
        try:
            result = self._dokku.start_app(request, cancel=cancel)
        except (ReuseUnavailable, ReuseUnverified):
            return self._deploy_request(request, cancel, for_start=True)
        return self._verified_release(request, result)

    @staticmethod
    def _verified_release(request: DeployRequest, result: DeployResult) -> VerifiedRelease:
        if (
            result.status != STATUS_RUNNING or result.cutover != CUTOVER_SWITCHED
            or result.provider_app != request.provider_app
        ):
            raise DeployInterrupted()
        return VerifiedRelease(
            request.app_id, result.source_version, result.source_digest,
            result.image_id, result.container_id, request.port,
        )

    def stop(self, app: App, cancel: Event) -> None:
        if app.provider_handle:
            self._dokku.stop_app(
                LifecycleRequest(app.id, app.provider_handle), cancel=cancel
            )

    def delete(self, app: App, cancel: Event) -> None:
        if app.provider_handle:
            self._dokku.destroy_app(
                LifecycleRequest(app.id, app.provider_handle), cancel=cancel
            )
