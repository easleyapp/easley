"""Dokku provider adapter for deployment, lifecycle and read-only evidence.

The adapter owns provider command sequences, source-image labels, private
loopback routing, runtime bounds, workspace network attachment, local-image
deployment and the evidence checks that gate activation. Authorization, source
selection, request identity and durable operation state stay in the core.

Every provider command goes through an injected :class:`CommandRunner`; every
health probe and host-port read goes through an injected callable. Nothing here
opens a socket or runs a provider command by itself, so tests use a fake runner
and production supplies :class:`easley_core.runtime.commands.ProcessRunner`.
Host-wide network policy is an injected callback from the operator lane. The
adapter fails closed before any provider effect when that callback is missing.

Values returned by :meth:`Dokku.inspect` and
:meth:`Dokku.verify_serving_identity` carry paired ``*_read`` flags. An
unreadable report is reported as unavailable, never as a valid zero. The caller
must not record activation from command exit status alone.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol

from .commands import CommandResult, CommandRunner
from .dokku_rollout import local_rollout
from .inspection import (
    IMAGE_REF_RE,
    LABEL_APP_ID,
    LABEL_DOKKU_APP_NAME,
    LABEL_SOURCE_DIGEST,
    LABEL_SOURCE_VERSION,
    SHORT_HEX_RE,
    SOURCE_DIGEST_RE,
    InspectionError,
    app_listed,
    parse_attached_network_value,
    parse_container_inspect,
    parse_formations,
    parse_image_inspect,
    parse_nginx_listens,
    parse_port_map_json,
    parse_process_report,
    parse_scale_web,
    read_listening_addresses,
    single_report_value,
)

# A health checker receives the absolute URL and a timeout in seconds. It must
# raise on any response of 400 or above, redirect, proxy use or transport error.
HealthCheck = Callable[[str, float], None]
# A listen reader receives the host port and returns loopback socket strings
# such as ``127.0.0.1:20001`` or ``[::1]:20001``.
ListenCheck = Callable[[int], Sequence[str]]
# An observer records one deployment stage. The duration is in seconds.
Observe = Callable[[str, str, bool, float], None]


class NetworkPolicy(Protocol):
    def __call__(
        self,
        workspace_id: int,
        *,
        timeout: float | None,
        cancel: threading.Event | None,
    ) -> None: ...


# Source identity image labels are baked into the accepted build, so a label
# applied at run time cannot certify an older image.

# Serving identity states.
IDENTITY_UNKNOWN = "unknown"
IDENTITY_VERIFIED = "verified"
IDENTITY_MISMATCH = "mismatch"
IDENTITY_UNVERIFIED = "unverified"
IDENTITY_UNAVAILABLE = "unavailable"

# Deployment statuses reported to the operation dispatcher.
STATUS_PENDING = "pending"
STATUS_BUILDING = "building"
STATUS_RUNNING = "running"
STATUS_FAILED = "failed"

# Cutover classifications.
CUTOVER_NONE = "none"
CUTOVER_SWITCHED = "switched"
CUTOVER_UNKNOWN = "unknown"

# Private routing and health classifications.
ROUTING_UNKNOWN = "unknown"
ROUTING_VERIFIED = "verified"
ROUTING_PENDING = "pending"
ROUTING_FAILED = "failed"
ROUTING_UNAVAILABLE = "unavailable"
HEALTH_UNKNOWN = "unknown"
HEALTH_OK = "ok"
HEALTH_FAILED = "failed"

# Provider handles.
PROVIDER_APP_PREFIX = "easley-"
PROVIDER_APP_MAX_LEN = 63
HANDLE_APP_PREFIX = "easley-app-"
PROVIDER_APP_MARKER_KEY = "EASLEY_APP_ID"

# Workspace networks.
WORKSPACE_NETWORK_PREFIX = "easley-ws-"
INTERNAL_HOSTNAME_SUFFIX = ".easley.internal"

# Runtime defaults.
DEFAULT_CONTAINER_PORT = 5000
DEFAULT_HEALTH_PATH = "/healthz"
DEFAULT_MIN_DOKKU_VERSION = "0.38.33"
DEFAULT_BUILD_TIMEOUT = 15 * 60.0
DEFAULT_MAX_DEPLOY_DURATION = DEFAULT_BUILD_TIMEOUT + 5 * 60.0
DEFAULT_LOG_LIMIT = 4096
DEFAULT_RUNTIME_LOG_LINES = 100
MAX_RUNTIME_LOG_LINES = 10000
RUNTIME_BYTE_LIMIT = 256 * 1024

_MAX_VERIFY_ATTEMPTS = 100
_HEALTH_PROBE_TIMEOUT = 5.0

APP_ID_RE = re.compile(r"app_[0-9a-f]{32}\Z", re.ASCII)
FULL_HEX_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
DOKKU_VERSION_RE = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)", re.ASCII)
INTERNAL_ORIGIN_LABEL_RE = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII
)
HEALTH_PATH_RE = re.compile(r"/[A-Za-z0-9._/-]*\Z", re.ASCII)

_CONTAINER_IDENTITY_FORMAT = (
    "{{.Id}}|{{.Image}}|"
    f'{{{{index .Config.Labels "{LABEL_DOKKU_APP_NAME}"}}}}'
)
_IMAGE_IDENTITY_FORMAT = (
    "{{.Id}}|"
    f'{{{{index .Config.Labels "{LABEL_APP_ID}"}}}}|'
    f'{{{{index .Config.Labels "{LABEL_SOURCE_VERSION}"}}}}|'
    f'{{{{index .Config.Labels "{LABEL_SOURCE_DIGEST}"}}}}'
)
_RUNTIME_NETWORK_FORMAT = "{{json .NetworkSettings.Networks}}"

_BUILD_ARGUMENT_SETTINGS = ("DOKKU_DOCKER_BUILD_OPTS", "DOKKU_GLOBAL_BUILD_ARGS")
_BUILD_ARGUMENT_NAMES = frozenset(_BUILD_ARGUMENT_SETTINGS)

_DEFAULT_HEALTH_INITIAL_DELAY = 3
_DEFAULT_HEALTH_WAIT = 3
_DEFAULT_HEALTH_TIMEOUT = 3
_DEFAULT_HEALTH_ATTEMPTS = 5
_DEFAULT_WAIT_TO_RETIRE = 30
_DEFAULT_VERIFY_ATTEMPTS = 5
_DEFAULT_VERIFY_RETRY_DELAY = 3.0


class ProviderError(RuntimeError):
    """Base class for provider adapter failures."""

    code = "provider_error"


class ProviderCommandError(ProviderError):
    """A provider command exited unsuccessfully."""

    code = "provider_command_failed"

    def __init__(self, prefix: str, result: CommandResult, detail: str = "") -> None:
        message = f"{prefix}: {detail}" if detail else prefix
        super().__init__(message)
        self.result = result
        self.detail = detail


class ProviderTimeout(ProviderError):
    """A provider command or the overall operation exceeded its deadline."""

    code = "provider_timeout"

    def __init__(self, argv: Sequence[str], result: CommandResult | None = None) -> None:
        name = argv[0] if argv else "provider command"
        super().__init__(f"{name}: command timed out")
        self.argv = tuple(argv)
        self.result = result


class ProviderCancelled(ProviderError):
    """A provider command was cancelled cooperatively."""

    code = "provider_cancelled"

    def __init__(self, argv: Sequence[str], result: CommandResult | None = None) -> None:
        name = argv[0] if argv else "provider command"
        super().__init__(f"{name}: command was cancelled")
        self.argv = tuple(argv)
        self.result = result


class ProviderAssociationError(ProviderError):
    """A provider resource's ownership by the immutable app is unproved."""

    code = "provider_association"


class ProviderUnsupported(ProviderError):
    """The installed provider cannot run the required native checks."""

    code = "provider_unsupported"


class ProviderNetworkPolicyUnconfigured(ProviderError):
    """Host-wide network policy was not injected for this adapter."""

    code = "provider_network_policy_unconfigured"


class ProviderLifecycleUnconfigured(ProviderError):
    """Lifecycle methods were called without a provider command runner."""

    code = "provider_lifecycle_unconfigured"


class ReuseUnavailable(ProviderError):
    """Start found no readable current provider image."""

    code = "provider_reuse_unavailable"


class ReuseUnverified(ProviderError):
    """Start's current image cannot be tied to the requested source identity."""

    code = "provider_reuse_unverified"


@dataclass(frozen=True, slots=True)
class SourceIdentity:
    """The immutable identity baked into one release image."""

    app_id: str
    version: int
    digest: str
    provider_app: str

    def validate(self) -> None:
        """Reject an identity that must not reach an image label."""
        if not valid_app_id(self.app_id):
            raise ProviderError(
                f"source identity: invalid immutable app id {self.app_id!r}"
            )
        if self.version <= 0:
            raise ProviderError("source identity: source version must be positive")
        if not SOURCE_DIGEST_RE.fullmatch(self.digest):
            raise ProviderError(
                "source identity: source digest must be 64 lowercase hex characters"
            )
        if not valid_provider_app_name(self.provider_app):
            raise ProviderError(
                f"source identity: invalid provider app {self.provider_app!r}"
            )

    def well_formed(self) -> bool:
        """Report whether this identity is complete and canonical."""
        try:
            self.validate()
        except ProviderError:
            return False
        return True


@dataclass(frozen=True, slots=True)
class ServingIdentity:
    """Read-only evidence for the single web container serving one app.

    A zero value is meaningful only when :attr:`read` is true. ``provider_app``
    is the live container association and must match the persisted handle.
    """

    read: bool = False
    web_read: bool = False
    state: str = IDENTITY_UNKNOWN
    container_id: str = ""
    image_id: str = ""
    app_id: str = ""
    source_version: int = 0
    source_digest: str = ""
    provider_app: str = ""
    web_containers: int = 0
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ResourceBounds:
    """Per-app runtime limits applied as deploy-phase Docker options.

    Empty or zero fields are omitted, so the zero value is a no-op.
    """

    cpus: str = ""
    memory: str = ""
    pids: int = 0
    storage: str = ""

    def deploy_options(self) -> tuple[str, ...]:
        """Return the Docker options in apply order."""
        options: list[str] = []
        if self.memory:
            options.append(f"--memory={self.memory}")
        if self.cpus:
            options.append(f"--cpus={self.cpus}")
        if self.pids > 0:
            options.append(f"--pids-limit={self.pids}")
        if self.storage:
            options.append(f"--storage-opt size={self.storage}")
        return tuple(options)

    def runtime_deploy_options(self, alias: str) -> tuple[str, ...]:
        """Combine runtime bounds with the private workspace alias."""
        return (*self.deploy_options(), f"--network-alias={alias}")


@dataclass(frozen=True, slots=True)
class RolloutConfig:
    """Bounds for one release replacement. Zero values select defaults."""

    initial_delay: int = 0
    wait: int = 0
    timeout: int = 0
    attempts: int = 0
    wait_to_retire: int = 0
    min_dokku_version: str = ""
    docker_command: str = ""
    build_timeout: float = 0.0
    max_duration: float = 0.0
    verify_attempts: int = 0
    verify_retry_delay: float = 0.0

    def with_defaults(self) -> RolloutConfig:
        """Return a copy with every nonpositive bound replaced by its default."""
        minimum = self.min_dokku_version
        if not minimum or not version_at_least(minimum, DEFAULT_MIN_DOKKU_VERSION):
            minimum = DEFAULT_MIN_DOKKU_VERSION
        return replace(
            self,
            initial_delay=(
                self.initial_delay
                if self.initial_delay > 0
                else _DEFAULT_HEALTH_INITIAL_DELAY
            ),
            wait=self.wait if self.wait > 0 else _DEFAULT_HEALTH_WAIT,
            timeout=self.timeout if self.timeout > 0 else _DEFAULT_HEALTH_TIMEOUT,
            attempts=(
                self.attempts if self.attempts > 0 else _DEFAULT_HEALTH_ATTEMPTS
            ),
            wait_to_retire=(
                self.wait_to_retire
                if self.wait_to_retire > 0
                else _DEFAULT_WAIT_TO_RETIRE
            ),
            min_dokku_version=minimum,
            docker_command=self.docker_command or "docker",
            build_timeout=(
                self.build_timeout
                if self.build_timeout > 0
                else DEFAULT_BUILD_TIMEOUT
            ),
            max_duration=(
                self.max_duration
                if self.max_duration > 0
                else DEFAULT_MAX_DEPLOY_DURATION
            ),
            verify_attempts=min(
                self.verify_attempts
                if self.verify_attempts > 0
                else _DEFAULT_VERIFY_ATTEMPTS,
                _MAX_VERIFY_ATTEMPTS,
            ),
            verify_retry_delay=(
                self.verify_retry_delay
                if self.verify_retry_delay > 0
                else _DEFAULT_VERIFY_RETRY_DELAY
            ),
        )


@dataclass(slots=True)
class DeployRequest:
    """One stored app revision to build and run.

    ``source_digest`` is the validated digest from the source lane; the adapter
    never recomputes or guesses it. ``app_origin`` is the permanent stored
    origin label used for the private workspace hostname.
    """

    app_id: str
    provider_app: str
    version: int
    port: int
    source_dir: str | os.PathLike[str]
    data_dir: str | os.PathLike[str]
    workspace_id: int = 0
    container_port: int = 0
    health_path: str = ""
    source_digest: str = ""
    app_origin: str = ""
    attempt_id: int = 0
    previous_image_id: str = ""
    previous_identity: SourceIdentity | None = None
    observe: Observe | None = None


@dataclass(slots=True)
class DeployResult:
    """Outcome of a successful or classified deployment attempt."""

    status: str = STATUS_PENDING
    provider_app: str = ""
    source_version: int = 0
    source_digest: str = ""
    image_id: str = ""
    container_id: str = ""
    cutover: str = ""


class DeployFailure(ProviderError):
    """A typed build or verification failure carrying truthful evidence.

    ``result`` is the best known outcome so the dispatcher can persist it rather
    than infer one from an exit code. ``cutover`` is ``none`` only when evidence
    proves the previous release still serves.
    """

    code = "provider_deploy_failed"

    def __init__(
        self,
        *,
        app: str,
        stage: str,
        cutover: str,
        observed: ServingIdentity,
        previous: SourceIdentity | None,
        reason: str,
        cause: BaseException | None = None,
        result: DeployResult | None = None,
    ) -> None:
        super().__init__(
            f"deployment {stage} failed for {app} (cutover {cutover}): {reason}"
        )
        self.app = app
        self.stage = stage
        self.cutover = cutover
        self.observed = observed
        self.previous = previous
        self.reason = reason
        self.cause = cause
        self.result = result or DeployResult(provider_app=app, cutover=cutover)

    @property
    def post_cutover(self) -> bool:
        """Report whether traffic switched or the outcome is unverified."""
        return self.cutover != CUTOVER_NONE


class ServingIdentityError(DeployFailure):
    """Traffic switched but the serving release is not the requested source."""

    code = "provider_identity_failed"

    def __init__(
        self,
        *,
        app: str,
        expected: SourceIdentity,
        observed: ServingIdentity,
        reason: str,
        previous: SourceIdentity | None = None,
        cause: BaseException | None = None,
        result: DeployResult | None = None,
    ) -> None:
        super().__init__(
            app=app,
            stage="verify",
            cutover=CUTOVER_SWITCHED,
            observed=observed,
            previous=previous,
            reason=reason,
            cause=cause,
            result=result,
        )
        self.expected = expected


@dataclass(frozen=True, slots=True)
class LifecycleRequest:
    """One stored app and its persisted provider handle."""

    app_id: str
    provider_app: str


@dataclass(frozen=True, slots=True)
class NetworkMaintenanceRequest:
    """One settled running release to repair without changing its image.

    ``container_id`` is the recorded serving container. ``resume`` allows an
    interrupted repair to accept whichever container the retained image now
    serves while still proving the recorded image and release.
    """

    deploy: DeployRequest
    container_id: str
    resume: bool = False


@dataclass(frozen=True, slots=True)
class InspectRequest:
    """Read-only provider selection for one stored app.

    A nonpositive ``port`` skips the routing check. ``expected_version`` and
    ``expected_digest`` are compared with the serving image when present.
    """

    app_id: str
    provider_app: str
    port: int = 0
    container_port: int = 0
    health_path: str = ""
    expected_version: int = 0
    expected_digest: str = ""


@dataclass(slots=True)
class InspectResult:
    """Bounded operator-only provider evidence with paired read flags."""

    app: str = ""

    apps_read: bool = False
    exists: bool = False

    deployed_read: bool = False
    deployed: bool = False
    processes_read: bool = False
    processes: int = 0
    running_read: bool = False
    running: str = ""

    web_status_read: bool = False
    web_status: str = ""

    scale_read: bool = False
    scale_web: int = 0

    port_map_read: bool = False
    port_map: str = ""
    port_map_entries: tuple[str, ...] = ()
    expected_port_map: str = ""

    routing: str = ""
    routing_state: str = ROUTING_UNKNOWN
    health_state: str = HEALTH_UNKNOWN

    identity_read: bool = False
    identity_web_read: bool = False
    identity_state: str = IDENTITY_UNKNOWN
    image_id: str = ""
    container_id: str = ""
    identity_app_id: str = ""
    identity_source_version: int = 0
    identity_source_digest: str = ""
    identity_provider_app: str = ""
    web_containers: int = 0
    identity_detail: str = ""

    error: str = ""


@dataclass(frozen=True, slots=True)
class RoutingCheck:
    """Typed result shared by diagnostics and post-deployment verification."""

    port_map_read: bool = False
    port_map_entries: tuple[str, ...] = ()
    listeners: tuple[str, ...] = ()
    sockets_read: bool = False
    sockets: tuple[str, ...] = ()
    health_state: str = HEALTH_UNKNOWN
    state: str = ROUTING_UNKNOWN
    detail: str = ""


def valid_app_id(app_id: str) -> bool:
    """Report whether ``app_id`` is a canonical immutable app identifier."""
    return APP_ID_RE.fullmatch(app_id) is not None


def prepare_handle(app_id: str) -> str:
    """Derive the one bounded provider handle from an immutable app id."""
    if not app_id:
        raise ProviderError("app id is required")
    if not valid_app_id(app_id):
        raise ProviderError(f"invalid immutable app id {app_id!r}")
    handle = HANDLE_APP_PREFIX + app_id.removeprefix("app_")
    if not valid_provider_app_name(handle):
        raise ProviderError(
            f"derived provider app {handle!r} is not a valid managed name"
        )
    return handle


def valid_provider_app_name(name: str) -> bool:
    """Report whether ``name`` is syntactically a managed provider app name."""
    if not name or len(name) > PROVIDER_APP_MAX_LEN:
        return False
    if not name.startswith(PROVIDER_APP_PREFIX):
        return False
    for index, character in enumerate(name):
        if "a" <= character <= "z" or "0" <= character <= "9":
            continue
        if character == "-":
            if index == 0 or index == len(name) - 1:
                return False
            continue
        return False
    return "--" not in name


def require_app_handle(app_id: str, handle: str) -> None:
    """Require the supplied handle to be the one derived from ``app_id``."""
    want = prepare_handle(app_id)
    if handle != want:
        raise ProviderAssociationError(
            f"provider handle {handle!r} does not belong to app {app_id!r}"
        )


def require_managed_app(app: str) -> None:
    """Reject any name that is not an Easley-managed provider app."""
    if not app:
        raise ProviderError("provider app name is required")
    if not valid_provider_app_name(app):
        raise ProviderError(f"refusing to act on unmanaged provider app {app!r}")


def resolve_provider_app(provider_app: str) -> str:
    """Require the persisted provider handle."""
    if not provider_app:
        raise ProviderError("provider app name is required")
    if not valid_provider_app_name(provider_app):
        raise ProviderError(f"invalid provider app name {provider_app!r}")
    return provider_app


def has_provider_app(out: str, app: str) -> bool:
    """Report whether ``app`` appears as an exact line in ``apps:list``."""
    return any(line.strip() == app for line in out.splitlines())


def workspace_network_name(workspace_id: int) -> str:
    """Return the private Docker network name for a workspace."""
    return f"{WORKSPACE_NETWORK_PREFIX}{workspace_id}"


def internal_app_hostname(origin: str) -> str:
    """Return the private DNS name for a permanent stored origin."""
    if not origin:
        raise ProviderError("app origin is required for the private workspace hostname")
    if len(origin) > 63 or INTERNAL_ORIGIN_LABEL_RE.fullmatch(origin) is None:
        raise ProviderError("app origin is not a canonical lowercase DNS label")
    return origin + INTERNAL_HOSTNAME_SUFFIX


def parse_dokku_version(out: str) -> str:
    """Extract the first semantic version from provider output."""
    match = DOKKU_VERSION_RE.search(out)
    return match.group(0) if match else ""


def version_at_least(version: str, minimum: str) -> bool:
    """Compare two semantic versions numerically; malformed values are false."""
    parsed = _split_version(version)
    floor = _split_version(minimum)
    if parsed is None or floor is None:
        return False
    return parsed >= floor


def _split_version(value: str) -> tuple[int, int, int] | None:
    match = DOKKU_VERSION_RE.fullmatch(value)
    if match is None:
        match = DOKKU_VERSION_RE.search(value)
    if match is None:
        return None
    try:
        return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return None


def candidate_check_json(
    rollout: RolloutConfig, container_port: int, health_path: str
) -> bytes:
    """Return the native app.json candidate check."""
    if container_port <= 0:
        container_port = DEFAULT_CONTAINER_PORT
    if not health_path:
        health_path = DEFAULT_HEALTH_PATH
    payload = {
        "healthchecks": {
            "web": [
                {
                    "type": "startup",
                    "name": "easley-startup",
                    "path": health_path,
                    "port": container_port,
                    "scheme": "http",
                    "initialDelay": rollout.initial_delay,
                    "wait": rollout.wait,
                    "timeout": rollout.timeout,
                    "attempts": rollout.attempts,
                    "warn": False,
                }
            ]
        }
    }
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


class Dokku:
    """Build, run and inspect apps through the Dokku CLI.

    ``runner`` is required. ``health`` is required before any operation that
    verifies routing; without it, activation fails closed. ``listen`` defaults
    to the read-only host TCP table reader from :mod:`inspection`.
    ``network_policy`` is required for Deploy and Start and is owned by the
    operator lane.
    """

    def __init__(
        self,
        runner: CommandRunner,
        *,
        health: HealthCheck | None = None,
        listen: ListenCheck | None = None,
        network_policy: NetworkPolicy | None = None,
        container_port: int = DEFAULT_CONTAINER_PORT,
        health_path: str = DEFAULT_HEALTH_PATH,
        log_limit: int = DEFAULT_LOG_LIMIT,
        rollout: RolloutConfig | None = None,
        bounds: ResourceBounds | None = None,
        docker_command: str = "",
        dokku_root: Path = Path("/var/lib/dokku"),
    ) -> None:
        self.runner = runner
        self.health = health
        self.listen = listen or read_listening_addresses
        self.network_policy = network_policy
        self.container_port = container_port
        self.health_path = health_path
        self.log_limit = log_limit
        self.rollout = rollout or RolloutConfig()
        self.bounds = bounds or ResourceBounds()
        self.docker_command = docker_command
        self.dokku_root = dokku_root

    # ------------------------------------------------------------------
    # Public operations
    # ------------------------------------------------------------------

    def deploy(
        self,
        request: DeployRequest,
        *,
        cancel: threading.Event | None = None,
        for_start: bool = False,
    ) -> DeployResult:
        """Build the accepted source, deploy the image and verify serving.

        The caller supplies the validated source digest and editable source
        directory from the source lane. A failure after the build is classified
        from observed provider evidence and raised as :class:`DeployFailure`.
        A Start that needs a rebuild enables restore after verification.
        """
        self._require_runner()
        rc = self._rollout()
        deadline = self._deadline(rc)

        app = resolve_provider_app(request.provider_app)
        require_app_handle(request.app_id, app)
        alias = internal_app_hostname(request.app_origin)
        if request.version <= 0:
            raise ProviderError("source version must be positive")
        if not SOURCE_DIGEST_RE.fullmatch(request.source_digest):
            raise ProviderError(
                "stored source digest must be 64 lowercase hex characters"
            )
        source_dir = Path(request.source_dir)
        if not source_dir.is_dir() or not (source_dir / "Dockerfile").is_file():
            raise ProviderError("stored source must contain an editable Dockerfile")
        self._require_network_policy()

        identity = SourceIdentity(
            app_id=request.app_id,
            version=request.version,
            digest=request.source_digest,
            provider_app=app,
        )
        identity.validate()

        self._observe(request, "package", "", False, 0.0)
        started = time.monotonic()
        self._observe(
            request,
            "package",
            "Source digest: " + identity.digest,
            True,
            time.monotonic() - started,
        )

        self._observe(request, "configure", "", False, 0.0)
        configured = time.monotonic()
        data_dir = Path(request.data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        data_dir.chmod(0o777)
        self._observe(
            request,
            "configure",
            "Data volume prepared.",
            True,
            time.monotonic() - configured,
        )

        # Fail closed before any provider change when native checks cannot run.
        self._ensure_checks_supported(rc, cancel=cancel, deadline=deadline)

        present = self._provider_app_present(app, cancel=cancel, deadline=deadline)
        if present:
            self._require_association(app, request.app_id, cancel=cancel, deadline=deadline)
        else:
            result = self._run(
                ("dokku", "apps:create", app), cancel=cancel, deadline=deadline
            )
            if result.ok:
                self._establish_association(
                    app, request.app_id, cancel=cancel, deadline=deadline
                )
            elif self._already_exists(result):
                self._require_association(
                    app, request.app_id, cancel=cancel, deadline=deadline
                )
            else:
                try:
                    self._require_association(
                        app, request.app_id, cancel=cancel, deadline=deadline
                    )
                except ProviderError as exc:
                    raise ProviderAssociationError(
                        f"dokku apps:create: {self._detail(result)}"
                    ) from exc

        self._ensure_docker_local_scheduler(app, cancel=cancel, deadline=deadline)
        self._require_local_image_repository(app, cancel=cancel, deadline=deadline)
        self._apply_runtime_options(
            app, request, alias, cancel=cancel, deadline=deadline
        )
        self._apply_workspace_network(
            app, request, cancel=cancel, deadline=deadline
        )

        storage = f"{os.fspath(request.data_dir)}:/data"
        result = self._run(
            ("dokku", "storage:mount", app, storage),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok and not self._already_exists(result):
            raise ProviderCommandError(
                "dokku storage:mount", result, self._detail(result)
            )

        container_port, health_path = self._effective_runtime(request)
        if request.previous_identity is None or not self._can_reuse_private_routing(
            app, request.port, container_port, health_path, rc,
            stopped=for_start, cancel=cancel, deadline=deadline,
        ):
            self._apply_private_routing(
                app, request.port, container_port, cancel=cancel, deadline=deadline
            )

        self._require_ok(
            ("dokku", "ps:scale", "--skip-deploy", app, "web=1"),
            cancel=cancel,
            deadline=deadline,
        )
        self._require_ok(
            ("dokku", "builder:set", app, "selected", "dockerfile"),
            cancel=cancel,
            deadline=deadline,
        )
        self._require_ok(
            ("dokku", "builder-dockerfile:set", app, "dockerfile-path", "Dockerfile"),
            cancel=cancel,
            deadline=deadline,
        )
        self._ensure_runtime_only_build(app, cancel=cancel, deadline=deadline)
        self._configure_native_checks(
            app, rc, cancel=cancel, deadline=deadline
        )

        baseline = ServingIdentity()
        if request.previous_identity is not None:
            got, _ = self._verify_serving_identity(
                app,
                SourceIdentity("", 0, "", ""),
                rc,
                cancel=cancel,
                deadline=deadline,
            )
            if got.read and got.provider_app == app:
                baseline = got

        # Re-prove ownership immediately before the build.
        self._require_association(
            app, request.app_id, cancel=cancel, deadline=deadline
        )

        self._observe(request, "build", "", False, 0.0)
        try:
            tag, built_image_id = self._build_project_image(
                rc, request, identity, cancel=cancel, deadline=deadline
            )
        except (ProviderError, OSError) as exc:
            return self._raise_build_failure(
                app,
                "build",
                identity,
                request,
                baseline,
                rc,
                exc,
                cancel=cancel,
                deadline=deadline,
            )

        try:
            self._observe(request, "deploy", "", False, 0.0)
            self._rollout_local_image(
                app, tag, candidate_check_json(rc, container_port, health_path),
                cancel=cancel, deadline=deadline,
            )
        except (ProviderError, OSError) as exc:
            return self._raise_build_failure(
                app, "deploy", identity, request, baseline, rc, exc,
                cancel=cancel, deadline=deadline,
            )

        self._observe(request, "verify", "", False, 0.0)
        ps_result = self._run(
            ("dokku", "ps:report", app, "--format", "json"),
            cancel=cancel,
            deadline=deadline,
        )
        if not ps_result.ok:
            observed, _ = self._read_serving_evidence(
                app, rc, cancel=cancel, deadline=deadline
            )
            outcome = self._evidence_result(app, identity, CUTOVER_SWITCHED, observed)
            raise DeployFailure(
                app=app,
                stage="start",
                cutover=CUTOVER_SWITCHED,
                observed=observed,
                previous=request.previous_identity,
                reason="could not read provider process state: "
                + self._detail(ps_result),
                cause=ProviderCommandError(
                    "dokku ps:report", ps_result, self._detail(ps_result)
                ),
                result=outcome,
            )

        routing, verify_error = self._verify_private_routing(
            app,
            request.port,
            container_port,
            health_path,
            rc,
            cancel=cancel,
            deadline=deadline,
        )
        if verify_error is not None:
            report, _ = self._read_stdout(
                ("dokku", "ps:report", app, "--format", "json"),
                cancel=cancel,
                deadline=deadline,
            )
            observed, _ = self._read_serving_evidence(
                app, rc, cancel=cancel, deadline=deadline
            )
            outcome = self._evidence_result(app, identity, CUTOVER_SWITCHED, observed)
            reason = routing.detail
            if cancel is not None and cancel.is_set():
                reason = "deployment was cancelled"
            elif not reason:
                reason = str(verify_error)
            self._observe(request, "verify", report, True, 0.0)
            raise DeployFailure(
                app=app,
                stage="verify",
                cutover=CUTOVER_SWITCHED,
                observed=observed,
                previous=request.previous_identity,
                reason=self._bounded(reason),
                cause=verify_error,
                result=outcome,
            )

        observed, identity_error = self._identity_from_report(
            app,
            ps_result.stdout.decode("utf-8", "replace"),
            identity,
            rc,
            cancel=cancel,
            deadline=deadline,
        )
        outcome = self._evidence_result(app, identity, CUTOVER_SWITCHED, observed)
        if (
            identity_error is not None
            or observed.state != IDENTITY_VERIFIED
            or observed.image_id != built_image_id
        ):
            reason = observed.detail
            if not reason and identity_error is not None:
                reason = str(identity_error)
            if not reason:
                reason = "the serving container does not use the built image"
            raise ServingIdentityError(
                app=app,
                expected=identity,
                observed=observed,
                reason=reason,
                previous=request.previous_identity,
                cause=identity_error,
                result=outcome,
            )

        try:
            self._verify_workspace_runtime_network(
                observed.container_id, request, rc, cancel=cancel, deadline=deadline
            )
            self._require_ok(
                (rc.docker_command, "image", "tag", built_image_id, f"dokku/{app}:latest"),
                cancel=cancel, deadline=deadline,
            )
            image_id, error = self._provider_current_image(
                app, built_image_id, rc, cancel=cancel, deadline=deadline
            )
            if error is not None or image_id != built_image_id:
                raise ProviderError("could not verify the default image") from error
            if for_start:
                self._clear_restore_gate(app, cancel=cancel, deadline=deadline)
        except ProviderError as exc:
            raise DeployFailure(
                app=app,
                stage="verify",
                cutover=CUTOVER_SWITCHED,
                observed=observed,
                previous=request.previous_identity,
                reason=f"release verification failed: {exc}",
                cause=exc,
                result=outcome,
            ) from exc

        outcome.status = STATUS_RUNNING
        return outcome

    def start_app(
        self,
        request: DeployRequest,
        *,
        cancel: threading.Event | None = None,
    ) -> DeployResult:
        """Start the provider's current image when it proves the requested source."""
        self._require_runner()
        rc = self._rollout()
        deadline = self._deadline(rc)

        app = resolve_provider_app(request.provider_app)
        require_app_handle(request.app_id, app)
        request.provider_app = app
        expected = SourceIdentity(
            app_id=request.app_id,
            version=request.version,
            digest=request.source_digest,
            provider_app=app,
        )
        if not expected.well_formed():
            raise ReuseUnverified(
                "the requested source identity is incomplete or malformed"
            )
        internal_app_hostname(request.app_origin)
        self._require_network_policy()

        if not self._provider_app_present(app, cancel=cancel, deadline=deadline):
            raise ReuseUnavailable(f"provider app {app} does not exist")
        self._require_association(app, request.app_id, cancel=cancel, deadline=deadline)
        self._require_local_image_repository(app, cancel=cancel, deadline=deadline)

        try:
            image_id = self._matching_image_id(
                f"dokku/{app}:latest", expected, rc,
                cancel=cancel,
                deadline=deadline,
            )
        except ProviderError as exc:
            raise ReuseUnavailable(str(exc)) from exc
        if not image_id or image_id != request.previous_image_id:
            raise ReuseUnverified(
                "the provider image does not carry the requested source identity"
            )
        self._observe(request, "deploy", "", False, 0.0)
        return self._run_from_image(
            app,
            request,
            expected,
            image_id,
            rc,
            cancel=cancel,
            deadline=deadline,
        )

    def reconcile_running_network(
        self,
        request: NetworkMaintenanceRequest,
        *,
        cancel: threading.Event | None = None,
    ) -> DeployResult:
        """Repair only a proven running release from its exact recorded image.

        The preflight reads the recorded release, provider association, serving
        container, provider current image, formation, routing and health before
        any provider effect. It never builds source, creates an app, changes
        secrets or starts a stopped app.
        """
        self._require_runner()
        deploy = request.deploy
        app = self._validate_lifecycle(
            LifecycleRequest(deploy.app_id, deploy.provider_app)
        )
        internal_app_hostname(deploy.app_origin)
        expected = SourceIdentity(
            app_id=deploy.app_id,
            version=deploy.version,
            digest=deploy.source_digest,
            provider_app=app,
        )
        if (
            deploy.workspace_id <= 0
            or deploy.port <= 0
            or not expected.well_formed()
            or IMAGE_REF_RE.fullmatch(deploy.previous_image_id) is None
            or FULL_HEX_RE.fullmatch(request.container_id) is None
            or deploy.observe is None
        ):
            raise ProviderError(
                "network maintenance requires complete recorded runtime identity"
            )
        self._require_network_policy()
        rc = self._rollout()
        deadline = self._deadline(rc)

        self._require_association(
            app, deploy.app_id, cancel=cancel, deadline=deadline
        )
        observed, identity_error = self._verify_serving_identity(
            app,
            expected,
            rc,
            cancel=cancel,
            deadline=deadline,
        )
        if (
            identity_error is not None
            or observed.state != IDENTITY_VERIFIED
            or observed.image_id != deploy.previous_image_id
            or (
                not request.resume
                and observed.container_id != request.container_id
            )
        ):
            raise ProviderError(
                "network maintenance could not prove the recorded running release"
            )

        image_id, image_error = self._provider_current_image(
            app,
            deploy.previous_image_id,
            rc,
            cancel=cancel,
            deadline=deadline,
        )
        if image_error is not None or image_id != deploy.previous_image_id:
            raise ProviderError(
                "network maintenance could not prove the provider current image"
            )

        preflight = self.inspect(
            InspectRequest(
                app_id=deploy.app_id,
                provider_app=app,
                port=deploy.port,
                container_port=deploy.container_port,
                health_path=deploy.health_path,
                expected_version=deploy.version,
                expected_digest=deploy.source_digest,
            ),
            cancel=cancel,
        )
        if (
            not preflight.scale_read
            or preflight.scale_web != 1
            or not preflight.processes_read
            or preflight.processes != 1
            or preflight.identity_state != IDENTITY_VERIFIED
            or preflight.image_id != deploy.previous_image_id
            or preflight.container_id != observed.container_id
            or preflight.routing_state != ROUTING_VERIFIED
            or preflight.health_state != HEALTH_OK
        ):
            raise ProviderError(
                "network maintenance requires a healthy single-container release"
            )
        return self._run_from_image(
            app,
            deploy,
            expected,
            image_id,
            rc,
            maintenance=True,
            cancel=cancel,
            deadline=deadline,
        )

    def stop_app(
        self,
        request: LifecycleRequest,
        *,
        cancel: threading.Event | None = None,
    ) -> None:
        """Scale every process to zero and prove no container is running."""
        self._require_runner()
        rc = self._rollout()
        deadline = self._deadline(rc)
        app = self._validate_lifecycle(request)

        if not self._provider_app_present(app, cancel=cancel, deadline=deadline):
            self._verify_no_running_containers(
                app, rc, cancel=cancel, deadline=deadline
            )
            return
        self._require_association(app, request.app_id, cancel=cancel, deadline=deadline)

        self._require_ok(
            ("dokku", "ps:scale", "--replace", "--skip-deploy", app, "web=0"),
            cancel=cancel,
            deadline=deadline,
        )
        self._require_ok(
            ("dokku", "ps:stop", app), cancel=cancel, deadline=deadline
        )
        self._require_ok(
            ("dokku", "ps:set", app, "restore", "false"),
            cancel=cancel,
            deadline=deadline,
        )
        self._verify_stopped(app, rc, cancel=cancel, deadline=deadline)

    def destroy_app(
        self,
        request: LifecycleRequest,
        *,
        cancel: threading.Event | None = None,
    ) -> None:
        """Stop and force-destroy one managed app, then prove it is gone."""
        self._require_runner()
        rc = self._rollout()
        deadline = self._deadline(rc)
        self._validate_lifecycle(request)

        self.stop_app(request, cancel=cancel)
        deadline = self._deadline(rc)
        app = request.provider_app
        destroy_result = self._run(
            ("dokku", "apps:destroy", "--force", app),
            cancel=cancel,
            deadline=deadline,
        )
        list_result = self._run(
            ("dokku", "apps:list"), cancel=cancel, deadline=deadline
        )
        if not list_result.ok:
            raise ProviderCommandError(
                "dokku apps:list", list_result, self._detail(list_result)
            )
        list_out = list_result.stdout.decode("utf-8", "replace")
        if has_provider_app(list_out, app):
            if not destroy_result.ok:
                raise ProviderCommandError(
                    "dokku apps:destroy", destroy_result, self._detail(destroy_result)
                )
            raise ProviderError(f"provider app {app} still exists after destroy")
        self._verify_no_running_containers(
            app, rc, cancel=cancel, deadline=deadline
        )

    def inspect(
        self,
        request: InspectRequest,
        *,
        cancel: threading.Event | None = None,
    ) -> InspectResult:
        """Read provider evidence without creating, scaling or activating anything."""
        self._require_runner()
        if not valid_app_id(request.app_id):
            raise ProviderError(f"inspect: invalid immutable app id {request.app_id!r}")
        app = resolve_provider_app(request.provider_app)
        require_app_handle(request.app_id, app)
        rc = self._rollout()
        deadline = self._deadline(rc)

        result = InspectResult(
            app=app, routing_state=ROUTING_UNKNOWN, health_state=HEALTH_UNKNOWN
        )
        if request.port > 0:
            container_port, _ = self._effective_runtime_values(
                request.container_port, request.health_path
            )
            result.expected_port_map = f"http:{request.port}:{container_port}"

        apps_result = self._run(
            ("dokku", "apps:list"), cancel=cancel, deadline=deadline
        )
        if not apps_result.ok:
            result.error = self._command_text("dokku apps:list", apps_result)
            return result
        apps_out = apps_result.stdout.decode("utf-8", "replace")
        result.apps_read = True
        result.exists = app_listed(apps_out, app)
        if not result.exists:
            result.routing_state = ROUTING_PENDING
            return result

        ps_report = ""
        ps_result = self._run(
            ("dokku", "ps:report", app, "--format", "json"),
            cancel=cancel,
            deadline=deadline,
        )
        if not ps_result.ok:
            result.error = self._command_text("dokku ps:report", ps_result)
        else:
            ps_report = ps_result.stdout.decode("utf-8", "replace")
            try:
                parsed = parse_process_report(ps_report)
            except InspectionError:
                result.error = self._command_text(
                    "dokku ps:report", ps_result, "unreadable structured report"
                )
            else:
                result.deployed = parsed.deployed
                result.deployed_read = parsed.deployed_read
                result.processes = parsed.processes
                result.processes_read = parsed.processes_read
                result.running = parsed.running
                result.running_read = parsed.running_read
                if parsed.containers_read:
                    result.web_status = parsed.containers[0].state
                    result.web_status_read = True

        scale_result = self._run(
            ("dokku", "ps:scale", "--format", "json", app),
            cancel=cancel,
            deadline=deadline,
        )
        if not scale_result.ok:
            if not result.error:
                result.error = self._command_text("dokku ps:scale", scale_result)
        else:
            try:
                result.scale_web = parse_scale_web(
                    scale_result.stdout.decode("utf-8", "replace")
                )
            except InspectionError:
                if not result.error:
                    result.error = self._command_text(
                        "dokku ps:scale", scale_result, "unreadable formation report"
                    )
            else:
                result.scale_read = True

        if request.port <= 0:
            ports_result = self._run(
                ("dokku", "ports:report", app, "--ports-map-json"),
                cancel=cancel,
                deadline=deadline,
            )
            if not ports_result.ok:
                if not result.error:
                    result.error = self._command_text(
                        "dokku ports:report", ports_result
                    )
            else:
                try:
                    entries = parse_port_map_json(
                        ports_result.stdout.decode("utf-8", "replace")
                    )
                except InspectionError:
                    if not result.error:
                        result.error = self._command_text(
                            "dokku ports:report",
                            ports_result,
                            "malformed port map",
                        )
                else:
                    result.port_map_entries = entries
                    result.port_map_read = True
                    result.port_map = self._bounded(" ".join(entries))
        else:
            if result.deployed_read and not result.deployed:
                result.routing = "pending: app not deployed yet"
                result.routing_state = ROUTING_PENDING
            elif not result.deployed_read:
                result.routing = "could not read provider deploy state"
                result.routing_state = ROUTING_UNAVAILABLE
            else:
                container_port, health_path = self._effective_runtime_values(
                    request.container_port, request.health_path
                )
                check = self._check_private_routing(
                    app,
                    request.port,
                    container_port,
                    health_path,
                    rc,
                    cancel=cancel,
                    deadline=deadline,
                )
                result.routing = self._bounded(check.detail)
                result.routing_state = check.state
                result.health_state = check.health_state
                if check.port_map_read:
                    result.port_map_read = True
                    result.port_map_entries = check.port_map_entries
                    result.port_map = self._bounded(" ".join(check.port_map_entries))

        expected = SourceIdentity(
            app_id=request.app_id,
            version=request.expected_version,
            digest=request.expected_digest,
            provider_app=app,
        )
        identity, identity_error = self._identity_from_report(
            app,
            ps_report,
            expected,
            rc,
            cancel=cancel,
            deadline=deadline,
        )
        result.identity_read = identity.read
        result.identity_web_read = identity.web_read
        result.identity_state = identity.state
        result.image_id = identity.image_id
        result.container_id = identity.container_id
        result.identity_app_id = identity.app_id
        result.identity_source_version = identity.source_version
        result.identity_source_digest = identity.source_digest
        result.identity_provider_app = identity.provider_app
        result.web_containers = identity.web_containers
        result.identity_detail = self._bounded(identity.detail)
        if identity_error is not None and not result.error:
            result.error = self._command_text(
                f"{rc.docker_command} inspect", identity_error.result
                if isinstance(identity_error, ProviderCommandError)
                else None,
                str(identity_error),
            )
        return result

    def verify_serving_identity(
        self,
        app: str,
        expected: SourceIdentity,
        *,
        cancel: threading.Event | None = None,
    ) -> tuple[ServingIdentity, ProviderError | None]:
        """Read the serving container and image and compare them with ``expected``."""
        self._require_runner()
        require_managed_app(app)
        if expected.app_id:
            require_app_handle(expected.app_id, app)
        rc = self._rollout()
        deadline = self._deadline(rc)
        return self._verify_serving_identity(
            app, expected, rc, cancel=cancel, deadline=deadline
        )

    # ------------------------------------------------------------------
    # Command helpers
    # ------------------------------------------------------------------

    def _require_runner(self) -> None:
        if self.runner is None:
            raise ProviderLifecycleUnconfigured("provider command runner is not configured")

    def _rollout(self) -> RolloutConfig:
        rc = self.rollout.with_defaults()
        if self.docker_command:
            rc = replace(rc, docker_command=self.docker_command)
        return rc

    @staticmethod
    def _deadline(rc: RolloutConfig) -> float:
        return time.monotonic() + rc.max_duration

    def _run(
        self,
        argv: Sequence[str],
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        if cancel is not None and cancel.is_set():
            raise ProviderCancelled(argv)
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProviderTimeout(argv)
            timeout = remaining if timeout is None else min(timeout, remaining)
        result = self.runner.run(argv, timeout=timeout, cancel=cancel)
        if result.timed_out:
            raise ProviderTimeout(argv, result)
        if result.cancelled:
            raise ProviderCancelled(argv, result)
        return result

    def _require_ok(
        self,
        argv: Sequence[str],
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        result = self._run(
            argv, cancel=cancel, deadline=deadline, timeout=timeout
        )
        if not result.ok:
            prefix = " ".join(argv[:2]) if len(argv) > 1 else argv[0]
            raise ProviderCommandError(prefix, result, self._detail(result))
        return result

    def _stdout(
        self,
        argv: Sequence[str],
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
        timeout: float | None = None,
    ) -> str:
        result = self._require_ok(
            argv, cancel=cancel, deadline=deadline, timeout=timeout
        )
        return result.stdout.decode("utf-8", "replace")

    def _read_stdout(
        self,
        argv: Sequence[str],
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> tuple[str, CommandResult]:
        result = self._run(argv, cancel=cancel, deadline=deadline)
        return result.stdout.decode("utf-8", "replace"), result

    def _detail(self, result: CommandResult) -> str:
        stderr = result.stderr.decode("utf-8", "replace").strip()
        stdout = result.stdout.decode("utf-8", "replace").strip()
        return self._bounded(stderr or stdout)

    def _bounded(self, text: str) -> str:
        text = text.strip()
        limit = self.log_limit if self.log_limit > 0 else DEFAULT_LOG_LIMIT
        if len(text) > limit:
            return text[-limit:]
        return text

    def _command_text(
        self,
        prefix: str,
        result: CommandResult | None,
        fallback: str = "",
    ) -> str:
        detail = fallback
        if result is not None:
            detail = self._detail(result) or fallback
        return f"{prefix}: {detail}" if detail else prefix

    @staticmethod
    def _already_exists(result: CommandResult) -> bool:
        text = (result.stdout + result.stderr).decode("utf-8", "replace").lower()
        return "already" in text

    @staticmethod
    def _option_absent(result: CommandResult) -> bool:
        text = (result.stdout + result.stderr).decode("utf-8", "replace").lower()
        return any(
            phrase in text
            for phrase in (
                "not found",
                "no options",
                "does not exist",
                "no docker-options",
                "no docker options",
            )
        )

    def _report_flag_value(
        self,
        app: str,
        command: str,
        flag: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> str:
        out = self._stdout(
            ("dokku", command, app, flag), cancel=cancel, deadline=deadline
        )
        try:
            return single_report_value(out)
        except InspectionError as exc:
            raise ProviderError(
                f"dokku {command} did not report a single {flag} value"
            ) from exc

    # ------------------------------------------------------------------
    # Provider association and presence
    # ------------------------------------------------------------------

    def _provider_app_present(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> bool:
        result = self._run(("dokku", "apps:list"), cancel=cancel, deadline=deadline)
        if not result.ok:
            raise ProviderCommandError(
                "dokku apps:list", result, self._detail(result)
            )
        return has_provider_app(
            result.stdout.decode("utf-8", "replace"), app
        )

    def _require_association(
        self,
        app: str,
        app_id: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        result = self._run(
            ("dokku", "config:get", app, PROVIDER_APP_MARKER_KEY),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            raise ProviderAssociationError(
                f"could not read the provider marker for {app}: "
                f"{self._detail(result)}"
            )
        got = result.stdout.decode("utf-8", "replace").strip()
        if got != app_id:
            raise ProviderAssociationError(
                f"provider app {app} is not associated with app {app_id}"
            )

    def _establish_association(
        self,
        app: str,
        app_id: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        result = self._run(
            (
                "dokku",
                "config:set",
                "--no-restart",
                app,
                f"{PROVIDER_APP_MARKER_KEY}={app_id}",
            ),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            raise ProviderAssociationError(
                f"could not record the provider marker for {app}: "
                f"{self._detail(result)}"
            )
        self._require_association(
            app, app_id, cancel=cancel, deadline=deadline
        )

    def _validate_lifecycle(self, request: LifecycleRequest) -> str:
        app = resolve_provider_app(request.provider_app)
        require_app_handle(request.app_id, app)
        return app

    # ------------------------------------------------------------------
    # Runtime configuration
    # ------------------------------------------------------------------

    def _effective_runtime(self, request: DeployRequest) -> tuple[int, str]:
        return self._effective_runtime_values(
            request.container_port, request.health_path
        )

    def _effective_runtime_values(
        self, container_port: int, health_path: str
    ) -> tuple[int, str]:
        port = container_port or self.container_port or DEFAULT_CONTAINER_PORT
        path = health_path or self.health_path or DEFAULT_HEALTH_PATH
        return port, path

    def _ensure_runtime_only_build(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        out = self._stdout(
            ("dokku", "builder:report", app, "--builder-computed-selected"),
            cancel=cancel,
            deadline=deadline,
        )
        if out.strip() != "dockerfile":
            raise ProviderUnsupported(
                "could not verify the Dockerfile builder"
            )
        out = self._stdout(
            ("dokku", "config:keys", app, "--merged"),
            cancel=cancel,
            deadline=deadline,
        )
        for name in out.split():
            if name in _BUILD_ARGUMENT_NAMES:
                raise ProviderUnsupported(
                    "runtime configuration must not override build arguments"
                )
        for name in _BUILD_ARGUMENT_SETTINGS:
            if name in os.environ:
                raise ProviderUnsupported(
                    f"the server environment sets {name}, which would override "
                    "build arguments"
                )
        self._ensure_build_options(app, cancel=cancel, deadline=deadline)

    def _ensure_build_options(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        out = self._stdout(
            ("dokku", "docker-options:report", app, "--docker-options-build"),
            cancel=cancel,
            deadline=deadline,
        )
        if out.split():
            raise ProviderUnsupported(
                "managed Dockerfile builds do not support custom build options"
            )

    def _apply_runtime_options(
        self,
        app: str,
        request: DeployRequest,
        alias: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        clear = self._run(
            ("dokku", "docker-options:clear", app, "deploy"),
            cancel=cancel,
            deadline=deadline,
        )
        if not clear.ok and not self._option_absent(clear):
            raise ProviderCommandError(
                "dokku docker-options:clear", clear, self._detail(clear)
            )
        options = self.bounds.runtime_deploy_options(alias)
        add = self._run(
            ("dokku", "docker-options:add", app, "deploy", *options),
            cancel=cancel,
            deadline=deadline,
        )
        if not add.ok:
            raise ProviderCommandError(
                "dokku docker-options:add", add, self._detail(add)
            )
        out = self._stdout(
            ("dokku", "docker-options:report", app, "--docker-options-deploy"),
            cancel=cancel,
            deadline=deadline,
        )
        try:
            value = single_report_value(out)
        except InspectionError as exc:
            raise ProviderError(
                "dokku docker-options:report did not report a single deploy value"
            ) from exc
        if not _report_has_deploy_options(value, options):
            raise ProviderError(
                "dokku docker-options:report did not confirm the configured "
                "runtime bounds and private alias"
            )

    def _require_network_policy(self) -> None:
        if self.network_policy is None:
            raise ProviderNetworkPolicyUnconfigured(
                "host network policy is not configured; inject the operator lane"
            )

    def _apply_workspace_network(
        self,
        app: str,
        request: DeployRequest,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        if request.workspace_id <= 0:
            raise ProviderError(
                f"workspace id is required to attach {app} to its workspace network"
            )
        name = workspace_network_name(request.workspace_id)
        create = self._run(
            ("dokku", "network:create", name), cancel=cancel, deadline=deadline
        )
        if not create.ok and not self._already_exists(create):
            raise ProviderCommandError(
                "dokku network:create", create, self._detail(create)
            )
        self._require_ok(
            ("dokku", "network:set", app, "initial-network", name),
            cancel=cancel,
            deadline=deadline,
        )
        got = self._report_flag_value(
            app,
            "network:report",
            "--network-computed-initial-network",
            cancel=cancel,
            deadline=deadline,
        )
        if got == "":
            raise ProviderError(
                "dokku network:report did not report the computed initial "
                f"network for {app}"
            )
        if got != name:
            raise ProviderError(
                f"dokku network:report reports initial network {got!r} for "
                f"{app}, want {name!r}"
            )
        for flag in (
            "--network-computed-attach-post-create",
            "--network-computed-attach-post-deploy",
        ):
            value = self._report_flag_value(
                app, "network:report", flag, cancel=cancel, deadline=deadline
            )
            for attached in parse_attached_network_value(value):
                if attached != name:
                    raise ProviderError(
                        f"dokku network:report attaches {app} to unexpected "
                        f"network {attached!r}, want only {name!r}"
                    )
        self.network_policy(
            request.workspace_id,
            timeout=None if deadline is None else max(0, deadline - time.monotonic()),
            cancel=cancel,
        )

    # ------------------------------------------------------------------
    # Rollout capability checks
    # ------------------------------------------------------------------

    def _ensure_checks_supported(
        self,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        result = self._run(
            ("dokku", "version"), cancel=cancel, deadline=deadline
        )
        if not result.ok:
            raise ProviderCommandError(
                "dokku version", result, self._detail(result)
            )
        version = parse_dokku_version(result.stdout.decode("utf-8", "replace"))
        if not version:
            raise ProviderUnsupported(
                "could not read the installed provider version from "
                f"{result.stdout.decode('utf-8', 'replace').strip()!r}"
            )
        if not version_at_least(version, rc.min_dokku_version):
            raise ProviderUnsupported(
                f"provider {version} is older than {rc.min_dokku_version}"
            )

    def _ensure_docker_local_scheduler(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        result = self._run(
            ("dokku", "scheduler:report", app, "--scheduler-computed-selected"),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            raise ProviderCommandError(
                "dokku scheduler:report", result, self._detail(result)
            )
        try:
            scheduler = single_report_value(
                result.stdout.decode("utf-8", "replace")
            )
        except InspectionError as exc:
            raise ProviderUnsupported(
                "could not read the selected scheduler"
            ) from exc
        if not scheduler:
            raise ProviderUnsupported("could not read the selected scheduler")
        if scheduler != "docker-local":
            raise ProviderUnsupported(
                f"selected scheduler {scheduler!r} is not docker-local"
            )

    def _configure_native_checks(
        self,
        app: str,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        self._require_ok(
            ("dokku", "checks:enable", app, "web"),
            cancel=cancel,
            deadline=deadline,
        )
        self._require_ok(
            ("dokku", "checks:set", app, "wait-to-retire", str(rc.wait_to_retire)),
            cancel=cancel,
            deadline=deadline,
        )
        disabled = self._report_flag_value(
            app, "checks:report", "--checks-disabled-list",
            cancel=cancel, deadline=deadline
        )
        if disabled == "":
            raise ProviderUnsupported("could not read the disabled checks list")
        skipped = self._report_flag_value(
            app, "checks:report", "--checks-skipped-list",
            cancel=cancel, deadline=deadline
        )
        if skipped == "":
            raise ProviderUnsupported("could not read the skipped checks list")
        if _checks_list_covers(disabled, "web") or _checks_list_covers(
            skipped, "web"
        ):
            raise ProviderUnsupported(
                "native deployment checks are disabled or skipped for web"
            )
        self._ensure_app_json_path(app, cancel=cancel, deadline=deadline)
        self._ensure_root_build_dir(app, cancel=cancel, deadline=deadline)

    def _ensure_app_json_path(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        result = self._run(
            ("dokku", "app-json:set", app, "appjson-path", "app.json"),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            raise ProviderUnsupported(
                f"dokku app-json:set appjson-path: {self._detail(result)}"
            )
        out = self._stdout(
            ("dokku", "app-json:report", app, "--app-json-computed-appjson-path"),
            cancel=cancel,
            deadline=deadline,
        )
        try:
            path = single_report_value(out).strip("/")
        except InspectionError as exc:
            raise ProviderUnsupported(
                "could not read the computed app.json path"
            ) from exc
        if not path:
            raise ProviderUnsupported("could not read the computed app.json path")
        if path != "app.json":
            raise ProviderUnsupported(
                f"computed app.json path {path!r} is not 'app.json'"
            )

    def _ensure_root_build_dir(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        out = self._stdout(
            ("dokku", "builder:report", app, "--builder-computed-build-dir"),
            cancel=cancel,
            deadline=deadline,
        )
        try:
            directory = single_report_value(out)
        except InspectionError as exc:
            raise ProviderUnsupported(
                "could not read the computed builder build directory"
            ) from exc
        if directory in ("", "/", "."):
            return
        raise ProviderUnsupported(
            f"builder build directory {directory!r} is not the source root; "
            "app.json would be ignored"
        )

    # ------------------------------------------------------------------
    # Private loopback routing
    # ------------------------------------------------------------------

    def _apply_private_routing(
        self,
        app: str,
        port: int,
        container_port: int,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        _validate_routing_target(app, port, container_port)
        self._ensure_routing_port_available(
            app, port, cancel=cancel, deadline=deadline
        )
        commands = (
            ("domains:disable", app),
            ("proxy:enable", app),
            ("proxy:set", app, "type", "nginx"),
            ("proxy:set", app, "proxy-port", str(port)),
            ("nginx:set", app, "bind-address-ipv4", "127.0.0.1"),
            ("nginx:set", app, "bind-address-ipv6", "::1"),
            ("nginx:set", app, "disable-custom-config", "true"),
            ("ports:set", app, f"http:{port}:{container_port}"),
        )
        for command in commands:
            result = self._run(
                ("dokku", *command), cancel=cancel, deadline=deadline
            )
            if not result.ok:
                raise ProviderCommandError(
                    f"dokku {command[0]}", result, self._detail(result)
                )
        if self._read_deployed(app, cancel=cancel, deadline=deadline):
            self._require_ok(
                ("dokku", "proxy:build-config", app),
                cancel=cancel,
                deadline=deadline,
            )

    def _can_reuse_private_routing(
        self,
        app: str,
        port: int,
        container_port: int,
        health_path: str,
        rc: RolloutConfig,
        *,
        stopped: bool = False,
        cancel: threading.Event | None,
        deadline: float | None,
    ) -> bool:
        """Read the effective settings and verify routing for the lifecycle state."""
        reports = (
            ("proxy", {
                "enabled": "true",
                "computed-disabled": "false",
                "computed-type": "nginx",
                "computed-proxy-port": str(port),
            }),
            ("domains", {"app-enabled": "false"}),
            ("nginx", {
                "computed-bind-address-ipv4": "127.0.0.1",
                "computed-bind-address-ipv6": "::1",
                "computed-disable-custom-config": "true",
            }),
        )
        for plugin, expected in reports:
            report = self._properties(
                plugin, app, cancel=cancel, deadline=deadline
            )
            if any(report.get(key) != value for key, value in expected.items()):
                return False
        check = self._check_private_routing(
            app, port, container_port, health_path, rc,
            stopped=stopped, cancel=cancel, deadline=deadline,
        )
        return check.state == ROUTING_VERIFIED and (stopped or check.health_state == HEALTH_OK)

    def _properties(
        self,
        plugin: str,
        app: str,
        *,
        cancel: threading.Event | None,
        deadline: float | None,
    ) -> dict[str, Any]:
        result = self._run(
            ("dokku", f"{plugin}:report", app, "--format", "json"),
            cancel=cancel, deadline=deadline,
        )
        if not result.ok or result.truncated:
            return {}
        try:
            report = json.loads(result.stdout)
        except ValueError:
            return {}
        return report if isinstance(report, dict) else {}

    def _ensure_routing_port_available(
        self,
        app: str,
        port: int,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        try:
            addresses = tuple(self.listen(port))
        except Exception as exc:
            raise ProviderError(f"inspect listening sockets: {exc}") from exc
        if not addresses:
            return
        out = self._stdout(
            ("dokku", "nginx:show-config", app),
            cancel=cancel,
            deadline=deadline,
        )
        parsed = parse_nginx_listens(out, port)
        if (
            f"127.0.0.1:{port}" not in parsed.listeners
            and f"[::1]:{port}" not in parsed.listeners
        ):
            raise ProviderError(
                f"host port {port} is already in use by another service"
            )

    def _read_deployed(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> bool:
        result = self._run(
            ("dokku", "ps:report", app, "--deployed"),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            raise ProviderCommandError(
                "dokku ps:report --deployed", result, self._detail(result)
            )
        value = result.stdout.decode("utf-8", "replace").strip().lower()
        if value == "true":
            return True
        if value == "false":
            return False
        raise ProviderError("unreadable deployed value")

    def _check_private_routing(
        self,
        app: str,
        port: int,
        container_port: int,
        health_path: str,
        rc: RolloutConfig,
        *,
        stopped: bool = False,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> RoutingCheck:
        try:
            _validate_routing_target(app, port, container_port)
        except ProviderError as exc:
            return RoutingCheck(state=ROUTING_UNAVAILABLE, detail=str(exc))
        expected = f"http:{port}:{container_port}"

        result = self._run(
            ("dokku", "ports:report", app, "--ports-map-json"),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            return RoutingCheck(
                state=ROUTING_FAILED,
                detail="could not read the port map: " + self._detail(result),
            )
        try:
            entries = parse_port_map_json(
                result.stdout.decode("utf-8", "replace")
            )
        except InspectionError as exc:
            return RoutingCheck(
                state=ROUTING_FAILED,
                detail=f"malformed provider port map: {exc}",
            )
        if not entries:
            return RoutingCheck(
                state=ROUTING_FAILED,
                port_map_read=True,
                detail=f"missing expected port mapping {expected}",
            )
        if len(entries) != 1 or entries[0] != expected:
            return RoutingCheck(
                state=ROUTING_FAILED,
                port_map_read=True,
                port_map_entries=entries,
                detail=f"unexpected port mapping {list(entries)}, want exactly {expected}",
            )
        check = RoutingCheck(port_map_read=True, port_map_entries=entries)

        try:
            sockets = tuple(self.listen(port))
        except Exception as exc:
            return replace(
                check,
                state=ROUTING_UNAVAILABLE,
                detail=f"could not inspect listening sockets: {exc}",
            )
        check = replace(check, sockets_read=True, sockets=sockets)
        if stopped and not sockets:
            return replace(check, state=ROUTING_VERIFIED)

        result = self._run(
            ("dokku", "nginx:show-config", app),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            return replace(
                check,
                state=ROUTING_FAILED,
                detail="could not read generated nginx config: "
                + self._detail(result),
            )
        config = result.stdout.decode("utf-8", "replace")
        if not config.strip():
            return replace(
                check,
                state=ROUTING_FAILED,
                detail="generated nginx config is empty",
            )
        parsed = parse_nginx_listens(config, port)
        check = replace(check, listeners=parsed.listeners)
        if parsed.problem:
            return replace(check, state=ROUTING_FAILED, detail=parsed.problem)

        if not sockets:
            return replace(
                check,
                state=ROUTING_FAILED,
                detail=f"nothing is listening on port {port}",
            )
        for address in sockets:
            if address not in (f"127.0.0.1:{port}", f"[::1]:{port}"):
                return replace(
                    check,
                    state=ROUTING_FAILED,
                    detail=f"non-loopback socket on port {port}: {address}",
                )
        check = replace(check, state=ROUTING_VERIFIED)
        if stopped:
            return check

        if health_path and HEALTH_PATH_RE.fullmatch(health_path) is None:
            return replace(
                check,
                health_state=HEALTH_FAILED,
                detail=f"invalid health path {health_path!r}",
            )
        if self.health is None:
            return replace(
                check,
                health_state=HEALTH_FAILED,
                detail="health probe is not configured",
            )
        url = f"http://127.0.0.1:{port}{health_path}"
        try:
            self.health(url, _HEALTH_PROBE_TIMEOUT)
        except Exception:
            return replace(
                check,
                health_state=HEALTH_FAILED,
                detail=f"health probe failed at {url}",
            )
        return replace(check, health_state=HEALTH_OK)

    def _verify_private_routing(
        self,
        app: str,
        port: int,
        container_port: int,
        health_path: str,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> tuple[RoutingCheck, ProviderError | None]:
        attempts = max(1, min(rc.verify_attempts, _MAX_VERIFY_ATTEMPTS))
        check = RoutingCheck()
        for attempt in range(attempts):
            if attempt > 0:
                if cancel is not None:
                    if cancel.wait(rc.verify_retry_delay):
                        return check, ProviderCancelled(("private-routing",))
                else:
                    time.sleep(rc.verify_retry_delay)
            check = self._check_private_routing(
                app,
                port,
                container_port,
                health_path,
                rc,
                cancel=cancel,
                deadline=deadline,
            )
            if check.state == ROUTING_VERIFIED and check.health_state == HEALTH_OK:
                return check, None
            if cancel is not None and cancel.is_set():
                return check, ProviderCancelled(("private-routing",))
        return check, ProviderError(
            f"private routing verification failed: {check.detail}"
        )

    # ------------------------------------------------------------------
    # Live evidence verification
    # ------------------------------------------------------------------

    def _verify_serving_identity(
        self,
        app: str,
        expected: SourceIdentity,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> tuple[ServingIdentity, ProviderError | None]:
        result = self._run(
            ("dokku", "ps:report", app, "--format", "json"),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            error = ProviderCommandError(
                "dokku ps:report", result, self._detail(result)
            )
            return (
                ServingIdentity(
                    state=IDENTITY_UNAVAILABLE,
                    detail=self._command_text("dokku ps:report", result),
                ),
                error,
            )
        return self._identity_from_report(
            app,
            result.stdout.decode("utf-8", "replace"),
            expected,
            rc,
            cancel=cancel,
            deadline=deadline,
        )

    def _identity_from_report(
        self,
        app: str,
        ps_report: str,
        expected: SourceIdentity,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> tuple[ServingIdentity, ProviderError | None]:
        try:
            report = parse_process_report(ps_report)
        except InspectionError:
            return (
                ServingIdentity(
                    state=IDENTITY_UNAVAILABLE,
                    detail="could not read the provider web container state",
                ),
                None,
            )
        if not report.containers_read:
            return (
                ServingIdentity(
                    state=IDENTITY_UNAVAILABLE,
                    detail="could not read the provider web container state",
                ),
                None,
            )
        containers = report.containers
        identity = ServingIdentity(web_containers=len(containers), web_read=True)
        if len(containers) != 1:
            identity = replace(
                identity,
                state=IDENTITY_MISMATCH,
                detail=f"observed {len(containers)} web containers, want exactly 1",
            )
            return identity, None
        container = containers[0]
        identity = replace(identity, container_id=container.cid)
        if container.state != "running" or SHORT_HEX_RE.fullmatch(container.cid) is None:
            return (
                replace(
                    identity,
                    state=IDENTITY_UNVERIFIED,
                    detail=f"web container {container.cid!r} is {container.state!r}, "
                    "want running with a valid container id",
                ),
                None,
            )

        result = self._run(
            (
                rc.docker_command,
                "inspect",
                "--format",
                _CONTAINER_IDENTITY_FORMAT,
                container.cid,
            ),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            error = ProviderCommandError(
                f"{rc.docker_command} inspect", result, self._detail(result)
            )
            return (
                replace(
                    identity,
                    state=IDENTITY_UNAVAILABLE,
                    detail="could not read the serving container identity",
                ),
                error,
            )
        inspected = parse_container_inspect(
            result.stdout.decode("utf-8", "replace")
        )
        if inspected is None:
            return (
                replace(
                    identity,
                    state=IDENTITY_UNAVAILABLE,
                    detail="could not parse the serving container identity",
                ),
                None,
            )
        container_id = inspected.container_id
        image_ref = inspected.image_ref
        live_app = inspected.app_name
        if FULL_HEX_RE.fullmatch(container_id) is None:
            return (
                replace(
                    identity,
                    state=IDENTITY_MISMATCH,
                    detail="serving container id is not a full Docker id",
                ),
                None,
            )
        if not container_id.startswith(container.cid):
            return (
                replace(
                    identity,
                    state=IDENTITY_MISMATCH,
                    detail="inspected container id does not match the provider report",
                ),
                None,
            )
        if IMAGE_REF_RE.fullmatch(image_ref) is None:
            return (
                replace(
                    identity,
                    state=IDENTITY_MISMATCH,
                    detail="serving container image id is not a valid immutable digest",
                ),
                None,
            )

        result = self._run(
            (
                rc.docker_command,
                "image",
                "inspect",
                "--format",
                _IMAGE_IDENTITY_FORMAT,
                image_ref,
            ),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            error = ProviderCommandError(
                f"{rc.docker_command} image inspect",
                result,
                self._detail(result),
            )
            return (
                replace(
                    identity,
                    state=IDENTITY_UNAVAILABLE,
                    detail="could not read the serving image identity",
                ),
                error,
            )
        image = parse_image_inspect(
            result.stdout.decode("utf-8", "replace")
        )
        if image is None:
            return (
                replace(
                    identity,
                    state=IDENTITY_UNAVAILABLE,
                    detail="could not parse the serving image identity",
                ),
                None,
            )
        image_id = image.image_id
        app_id = image.app_id
        version = image.source_version
        digest = image.source_digest
        if IMAGE_REF_RE.fullmatch(image_id) is None or image_id.lower() != image_ref:
            return (
                replace(
                    identity,
                    state=IDENTITY_MISMATCH,
                    detail="serving image identity does not match the container image",
                ),
                None,
            )
        if digest and SOURCE_DIGEST_RE.fullmatch(digest) is None:
            return (
                replace(
                    identity,
                    state=IDENTITY_MISMATCH,
                    detail="serving image source digest is not a canonical "
                    "SHA-256 digest",
                ),
                None,
            )
        if app_id and not valid_app_id(app_id):
            return (
                replace(
                    identity,
                    state=IDENTITY_MISMATCH,
                    detail="serving image app id is not a canonical immutable app id",
                ),
                None,
            )

        identity = replace(
            identity,
            read=True,
            container_id=container_id,
            image_id=image_id,
            provider_app=live_app,
            app_id=app_id,
            source_version=version,
            source_digest=digest,
        )
        if not app_id and version == 0 and not digest:
            return (
                replace(
                    identity,
                    state=IDENTITY_UNVERIFIED,
                    detail="the serving image has no Easley source identity labels",
                ),
                None,
            )
        if not expected.well_formed():
            return (
                replace(
                    identity,
                    state=IDENTITY_UNVERIFIED,
                    detail="no valid recorded source identity was provided to compare",
                ),
                None,
            )
        if (
            app_id != expected.app_id
            or version != expected.version
            or digest != expected.digest
        ):
            return (
                replace(
                    identity,
                    state=IDENTITY_MISMATCH,
                    detail=(
                        "serving image source identity "
                        f"app={app_id} version={version} digest={digest} does not "
                        f"match requested app={expected.app_id} "
                        f"version={expected.version} digest={expected.digest}"
                    ),
                ),
                None,
            )
        if live_app != expected.provider_app:
            return (
                replace(
                    identity,
                    state=IDENTITY_MISMATCH,
                    detail="serving container is associated with provider app "
                    f"{live_app!r}, want {expected.provider_app!r}",
                ),
                None,
            )
        return replace(identity, state=IDENTITY_VERIFIED), None

    def _read_serving_evidence(
        self,
        app: str,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> tuple[ServingIdentity, ProviderError | None]:
        return self._verify_serving_identity(
            app,
            SourceIdentity("", 0, "", ""),
            rc,
            cancel=cancel,
            deadline=deadline,
        )

    def _verify_workspace_runtime_network(
        self,
        container_id: str,
        request: DeployRequest,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        if request.workspace_id <= 0:
            raise ProviderError(
                "workspace id is required to verify the serving container network"
            )
        alias = internal_app_hostname(request.app_origin)
        if FULL_HEX_RE.fullmatch(container_id) is None:
            raise ProviderError("serving container id is not a full Docker id")
        result = self._run(
            (
                rc.docker_command,
                "inspect",
                "--format",
                _RUNTIME_NETWORK_FORMAT,
                container_id,
            ),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            raise ProviderCommandError(
                f"{rc.docker_command} inspect", result, self._detail(result)
            )
        endpoints = parse_runtime_networks(
            result.stdout.decode("utf-8", "replace")
        )
        require_runtime_workspace_network(
            endpoints,
            workspace_network_name(request.workspace_id),
            alias,
        )

    # ------------------------------------------------------------------
    # Image build and reuse
    # ------------------------------------------------------------------

    def _rollout_local_image(
        self,
        app: str,
        tag: str,
        check: bytes,
        *,
        cancel: threading.Event | None,
        deadline: float | None,
    ) -> None:
        try:
            with local_rollout(self.dokku_root, app, tag, check) as argv:
                result = self._run(argv, cancel=cancel, deadline=deadline)
            if not result.ok:
                raise ProviderCommandError("dokku deploy", result, "")
            saved = (self.dokku_root / "data" / "app-json" / app / "app.json").read_bytes()
        except OSError as exc:
            raise ProviderError("could not prepare or read the candidate HTTP check") from exc
        if saved != check:
            raise ProviderError("Dokku did not retain the candidate HTTP check")

    def _require_local_image_repository(
        self,
        app: str,
        *,
        cancel: threading.Event | None,
        deadline: float,
    ) -> None:
        report = self._properties("registry", app, cancel=cancel, deadline=deadline)
        if (
            report.get("computed-image-repo") != f"dokku/{app}"
            or report.get("computed-server") != ""
            or report.get("computed-push-on-release") != "false"
        ):
            raise ProviderUnsupported("Dokku must use the app's local image repository")
        skip = self._report_flag_value(
            app, "ps:report", "--ps-computed-skip-deploy", cancel=cancel, deadline=deadline
        )
        if skip != "false":
            raise ProviderUnsupported("Dokku deployment must be enabled")

    def _build_project_image(
        self,
        rc: RolloutConfig,
        request: DeployRequest,
        identity: SourceIdentity,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> tuple[str, str]:
        tag = f"easley-v{identity.version}-{identity.digest[:12]}"
        if request.attempt_id > 0:
            tag += f"-a{request.attempt_id}"
        reference = f"dokku/{identity.provider_app}:{tag}"
        self._require_ok(
            (
                rc.docker_command, "image", "build",
                "--file", str(Path(request.source_dir) / "Dockerfile"),
                "--tag", reference,
                "--label", f"{LABEL_APP_ID}={identity.app_id}",
                "--label", f"{LABEL_SOURCE_VERSION}={identity.version}",
                "--label", f"{LABEL_SOURCE_DIGEST}={identity.digest}",
                os.fspath(request.source_dir),
            ),
            cancel=cancel, deadline=deadline, timeout=rc.build_timeout,
        )
        image_id = self._matching_image_id(
            reference, identity, rc, cancel=cancel, deadline=deadline
        )
        if not image_id:
            raise ProviderError("the built image does not prove the requested source identity")
        return tag, image_id

    def _matching_image_id(
        self,
        reference: str,
        identity: SourceIdentity,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None,
        deadline: float | None,
    ) -> str:
        image = parse_image_inspect(self._stdout(
            (rc.docker_command, "image", "inspect", "--format", _IMAGE_IDENTITY_FORMAT, reference),
            cancel=cancel, deadline=deadline,
        ))
        if (
            image is None
            or IMAGE_REF_RE.fullmatch(image.image_id) is None
            or image.app_id != identity.app_id
            or image.source_version != identity.version
            or image.source_digest != identity.digest
        ):
            return ""
        return image.image_id

    def _provider_current_image(
        self,
        app: str,
        recorded_image_id: str,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> tuple[str, ProviderError | None]:
        if IMAGE_REF_RE.fullmatch(recorded_image_id) is None:
            return "", None
        reference, error = self._provider_image_reference(
            app, cancel=cancel, deadline=deadline
        )
        if error is not None or not reference:
            return "", error
        result = self._run(
            (rc.docker_command, "image", "inspect", "--format", "{{.Id}}", reference),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            return "", ProviderCommandError(
                f"{rc.docker_command} image inspect", result, self._detail(result)
            )
        resolved = result.stdout.decode("utf-8", "replace").strip().lower()
        if IMAGE_REF_RE.fullmatch(resolved) is None or resolved != recorded_image_id:
            return "", None
        return resolved, None

    def _provider_image_reference(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> tuple[str, ProviderError | None]:
        repo_out = self._stdout(
            ("dokku", "registry:report", app, "--registry-computed-image-repo"),
            cancel=cancel,
            deadline=deadline,
        )
        try:
            repo = single_report_value(repo_out)
        except InspectionError:
            return "", ProviderError(
                "could not read the computed provider image repository"
            )
        if not repo or " " in repo or "\t" in repo:
            return "", ProviderError(
                "could not read the computed provider image repository"
            )
        push_out = self._stdout(
            ("dokku", "registry:report", app, "--registry-computed-push-on-release"),
            cancel=cancel,
            deadline=deadline,
        )
        try:
            push = single_report_value(push_out)
        except InspectionError:
            return "", ProviderError(
                "could not read the computed provider push-on-release setting"
            )
        if push not in ("true", "false"):
            return "", ProviderError(
                "could not read the computed provider push-on-release setting"
            )
        tag = "latest"
        if push == "true":
            tag_out = self._stdout(
                ("dokku", "registry:report", app, "--registry-tag-version"),
                cancel=cancel,
                deadline=deadline,
            )
            try:
                tag = single_report_value(tag_out) or "1"
            except InspectionError:
                return "", ProviderError(
                    "could not read the computed provider image tag"
                )
            if " " in tag or "\t" in tag:
                return "", ProviderError(
                    "could not read the computed provider image tag"
                )
        return f"{repo}:{tag}", None

    def _run_from_image(
        self,
        app: str,
        request: DeployRequest,
        expected: SourceIdentity,
        verified_image_id: str,
        rc: RolloutConfig,
        *,
        maintenance: bool = False,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> DeployResult:
        self._ensure_checks_supported(rc, cancel=cancel, deadline=deadline)
        self._ensure_docker_local_scheduler(app, cancel=cancel, deadline=deadline)
        alias = internal_app_hostname(request.app_origin)
        self._apply_runtime_options(
            app, request, alias, cancel=cancel, deadline=deadline
        )
        self._apply_workspace_network(
            app, request, cancel=cancel, deadline=deadline
        )
        container_port, health_path = self._effective_runtime(request)
        if maintenance or not self._can_reuse_private_routing(
            app, request.port, container_port, health_path, rc,
            stopped=True, cancel=cancel, deadline=deadline,
        ):
            self._apply_private_routing(
                app, request.port, container_port, cancel=cancel, deadline=deadline
            )
        self._configure_native_checks(
            app, rc, cancel=cancel, deadline=deadline
        )

        if maintenance:
            self._observe(request, "maintenance", "", False, 0.0)
            self._require_ok(
                ("dokku", "ps:restart", app),
                cancel=cancel,
                deadline=deadline,
            )
        else:
            self._require_ok(
                ("dokku", "ps:scale", "--skip-deploy", app, "web=1"),
                cancel=cancel,
                deadline=deadline,
            )
            self._rollout_local_image(
                app, "latest", candidate_check_json(rc, container_port, health_path),
                cancel=cancel, deadline=deadline,
            )

        ps_result = self._run(
            ("dokku", "ps:report", app, "--format", "json"),
            cancel=cancel,
            deadline=deadline,
        )
        if not ps_result.ok:
            observed, _ = self._read_serving_evidence(
                app, rc, cancel=cancel, deadline=deadline
            )
            outcome = self._evidence_result(
                app, expected, CUTOVER_SWITCHED, observed
            )
            raise DeployFailure(
                app=app,
                stage="start",
                cutover=CUTOVER_SWITCHED,
                observed=observed,
                previous=request.previous_identity,
                reason="could not read provider process state: "
                + self._detail(ps_result),
                cause=ProviderCommandError(
                    "dokku ps:report", ps_result, self._detail(ps_result)
                ),
                result=outcome,
            )

        routing, verify_error = self._verify_private_routing(
            app,
            request.port,
            container_port,
            health_path,
            rc,
            cancel=cancel,
            deadline=deadline,
        )
        if verify_error is not None:
            observed, _ = self._read_serving_evidence(
                app, rc, cancel=cancel, deadline=deadline
            )
            outcome = self._evidence_result(
                app, expected, CUTOVER_SWITCHED, observed
            )
            reason = routing.detail
            if cancel is not None and cancel.is_set():
                reason = "start was cancelled"
            elif not reason:
                reason = str(verify_error)
            raise DeployFailure(
                app=app,
                stage="verify",
                cutover=CUTOVER_SWITCHED,
                observed=observed,
                previous=request.previous_identity,
                reason=reason,
                cause=verify_error,
                result=outcome,
            )

        observed, identity_error = self._identity_from_report(
            app,
            ps_result.stdout.decode("utf-8", "replace"),
            expected,
            rc,
            cancel=cancel,
            deadline=deadline,
        )
        outcome = self._evidence_result(
            app, expected, CUTOVER_SWITCHED, observed
        )
        if identity_error is not None or observed.state != IDENTITY_VERIFIED:
            reason = observed.detail
            if not reason and identity_error is not None:
                reason = str(identity_error)
            raise ServingIdentityError(
                app=app,
                expected=expected,
                observed=observed,
                reason=reason,
                previous=request.previous_identity,
                cause=identity_error,
                result=outcome,
            )
        if (
            verified_image_id
            and observed.image_id.lower() != verified_image_id.lower()
        ):
            raise DeployFailure(
                app=app,
                stage="verify",
                cutover=CUTOVER_SWITCHED,
                observed=observed,
                previous=request.previous_identity,
                reason="the started container image does not match the verified "
                "provider current image",
                result=outcome,
            )
        try:
            self._verify_workspace_runtime_network(
                observed.container_id, request, rc,
                cancel=cancel, deadline=deadline
            )
        except ProviderError as exc:
            raise DeployFailure(
                app=app,
                stage="verify",
                cutover=CUTOVER_SWITCHED,
                observed=observed,
                previous=request.previous_identity,
                reason=f"workspace runtime network verification failed: {exc}",
                cause=exc,
                result=outcome,
            ) from exc
        if not maintenance:
            self._clear_restore_gate(app, cancel=cancel, deadline=deadline)
        outcome.status = STATUS_RUNNING
        return outcome

    # ------------------------------------------------------------------
    # Stop and delete evidence
    # ------------------------------------------------------------------

    def _verify_stopped(
        self,
        app: str,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        scale_result = self._run(
            ("dokku", "ps:scale", "--format", "json", app),
            cancel=cancel,
            deadline=deadline,
        )
        if not scale_result.ok:
            raise ProviderCommandError(
                "dokku ps:scale", scale_result, self._detail(scale_result)
            )
        try:
            formations = parse_formations(
                scale_result.stdout.decode("utf-8", "replace")
            )
        except InspectionError as exc:
            raise ProviderError(
                "could not verify the persisted process formation"
            ) from exc
        web = formations.get("web")
        if web is None:
            raise ProviderError(
                "persisted process formation is missing web=0"
            )
        if web != 0:
            raise ProviderError(f"process web is still scaled to {web}")
        for process, quantity in formations.items():
            if quantity != 0:
                raise ProviderError(
                    f"process {process} is still scaled to {quantity}"
                )

        report_result = self._run(
            ("dokku", "ps:report", app, "--format", "json"),
            cancel=cancel,
            deadline=deadline,
        )
        if not report_result.ok:
            raise ProviderCommandError(
                "dokku ps:report", report_result, self._detail(report_result)
            )
        try:
            report = parse_process_report(
                report_result.stdout.decode("utf-8", "replace")
            )
        except InspectionError as exc:
            raise ProviderError(
                "could not verify the provider running state"
            ) from exc
        if not report.running_read:
            raise ProviderError("could not verify the provider running state")
        if report.running != "false":
            raise ProviderError(
                f"provider app {app} still reports running={report.running}"
            )
        restore = self._read_restore(app, cancel=cancel, deadline=deadline)
        if restore != "false":
            raise ProviderError(
                f"provider app {app} restore gate is {restore!r}, want false"
            )
        self._verify_no_running_containers(
            app, rc, cancel=cancel, deadline=deadline
        )

    def _read_restore(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> str:
        result = self._run(
            ("dokku", "ps:report", app, "--restore"),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            return ""
        value = result.stdout.decode("utf-8", "replace").strip()
        return value if value in ("true", "false") else ""

    def _clear_restore_gate(
        self,
        app: str,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        self._require_ok(
            ("dokku", "ps:set", app, "restore", ""),
            cancel=cancel,
            deadline=deadline,
        )
        restore = self._read_restore(app, cancel=cancel, deadline=deadline)
        if not restore:
            raise ProviderError("could not read the restore gate after clearing it")
        if restore != "true":
            raise ProviderError(
                f"provider app {app} restore gate is {restore!r} after clearing, "
                "want true"
            )

    def _verify_no_running_containers(
        self,
        app: str,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        result = self._run(
            (
                rc.docker_command,
                "ps",
                "--filter",
                f"label={LABEL_DOKKU_APP_NAME}={app}",
                "--format",
                "{{.ID}}",
            ),
            cancel=cancel,
            deadline=deadline,
        )
        if not result.ok:
            raise ProviderCommandError(
                f"{rc.docker_command} ps", result, self._detail(result)
            )
        ids = result.stdout.decode("utf-8", "replace").split()
        if ids:
            raise ProviderError(
                f"provider app {app} still has {len(ids)} running container(s)"
            )

    # ------------------------------------------------------------------
    # Evidence helpers
    # ------------------------------------------------------------------

    def _read_serving(
        self,
        app: str,
        rc: RolloutConfig,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> ServingIdentity:
        observed, _ = self._read_serving_evidence(
            app, rc, cancel=cancel, deadline=deadline
        )
        return observed

    def _evidence_result(
        self,
        app: str,
        identity: SourceIdentity,
        cutover: str,
        observed: ServingIdentity,
    ) -> DeployResult:
        return DeployResult(
            provider_app=app,
            source_version=identity.version,
            source_digest=identity.digest,
            image_id=observed.image_id,
            container_id=observed.container_id,
            cutover=cutover,
        )

    def _raise_build_failure(
        self,
        app: str,
        stage: str,
        intended: SourceIdentity,
        request: DeployRequest,
        baseline: ServingIdentity,
        rc: RolloutConfig,
        cause: BaseException,
        *,
        cancel: threading.Event | None = None,
        deadline: float | None = None,
    ) -> DeployResult:
        observed = self._read_serving(
            app, rc, cancel=cancel, deadline=deadline
        )
        cutover = CUTOVER_UNKNOWN
        if _same_serving_process(baseline, observed):
            cutover = CUTOVER_NONE
        elif _matches_identity(observed, intended):
            cutover = CUTOVER_SWITCHED
        elif request.previous_identity is not None and _matches_identity(
            observed, request.previous_identity
        ):
            cutover = CUTOVER_NONE
        outcome = self._evidence_result(app, intended, cutover, observed)
        raise DeployFailure(
            app=app,
            stage=stage,
            cutover=cutover,
            observed=observed,
            previous=request.previous_identity,
            reason=str(cause),
            cause=cause,
            result=outcome,
        )

    def _observe(
        self,
        request: DeployRequest,
        stage: str,
        output: str,
        done: bool,
        duration: float,
    ) -> None:
        if request.observe is not None:
            request.observe(stage, output, done, duration)


def _validate_routing_target(app: str, port: int, container_port: int) -> None:
    require_managed_app(app)
    if port < 1024 or port > 65535 or port == 8080:
        raise ProviderError(f"invalid private routing port {port}")
    if container_port < 1 or container_port > 65535:
        raise ProviderError(f"invalid application container port {container_port}")


def _report_has_deploy_options(value: str, options: Sequence[str]) -> bool:
    tokens = value.split()
    return all(_deploy_option_present(tokens, option) for option in options)


def _deploy_option_present(tokens: Sequence[str], option: str) -> bool:
    want = option.split()
    if not want:
        return False
    for index in range(len(tokens) - len(want) + 1):
        if list(tokens[index : index + len(want)]) == want:
            return True
    return False


def _checks_list_covers(value: str, process: str) -> bool:
    value = value.strip()
    if not value or value == "none":
        return False
    return any(part.strip() in (process, "_all_") for part in value.split(","))


def _matches_identity(
    observed: ServingIdentity, expected: SourceIdentity
) -> bool:
    return (
        observed.read
        and observed.app_id == expected.app_id
        and observed.source_version == expected.version
        and observed.source_digest == expected.digest
        and observed.provider_app == expected.provider_app
    )


def _same_serving_process(
    baseline: ServingIdentity, observed: ServingIdentity
) -> bool:
    return (
        baseline.read
        and observed.read
        and _valid_association(baseline.provider_app)
        and baseline.provider_app == observed.provider_app
        and bool(baseline.image_id)
        and baseline.image_id == observed.image_id
        and bool(baseline.container_id)
        and baseline.container_id == observed.container_id
    )


def _valid_association(app: str) -> bool:
    return bool(app) and app != "<no value>"


def parse_runtime_networks(
    out: str,
) -> dict[str, tuple[str, ...]]:
    """Decode a container network map, rejecting duplicates and malformed values."""
    body = out.strip()
    if not body:
        raise ProviderError("could not read the serving container networks")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        for key, _ in pairs:
            if key in seen:
                raise ValueError("duplicate network")
            seen.add(key)
        return dict(pairs)

    try:
        document = json.loads(body, object_pairs_hook=reject_duplicates)
    except (TypeError, ValueError) as exc:
        raise ProviderError("could not read the serving container networks") from exc
    if not isinstance(document, dict):
        raise ProviderError("could not read the serving container networks")
    endpoints: dict[str, tuple[str, ...]] = {}
    for name, endpoint in document.items():
        if not isinstance(name, str) or not isinstance(endpoint, dict):
            raise ProviderError("could not read the serving container networks")
        aliases = endpoint.get("Aliases", [])
        if not isinstance(aliases, list) or any(
            not isinstance(alias, str) for alias in aliases
        ):
            raise ProviderError("could not read the serving container networks")
        endpoints[name] = tuple(aliases)
    return endpoints


def require_runtime_workspace_network(
    endpoints: dict[str, tuple[str, ...]], network: str, alias: str
) -> None:
    """Require the sole workspace network and its private alias."""
    if network not in endpoints:
        raise ProviderError(
            "the serving container is not attached to its workspace network"
        )
    if len(endpoints) != 1:
        raise ProviderError(
            "the serving container is attached to an unexpected additional network"
        )
    found = False
    for candidate in endpoints[network]:
        if candidate == alias:
            found = True
            continue
        lowered = candidate.lower().rstrip(".")
        if lowered.endswith(INTERNAL_HOSTNAME_SUFFIX):
            raise ProviderError(
                "the serving container carries a private alias for another app"
            )
    if not found:
        raise ProviderError(
            "the serving container does not carry its private workspace alias"
        )


__all__ = [
    "CUTOVER_NONE",
    "CUTOVER_SWITCHED",
    "CUTOVER_UNKNOWN",
    "DEFAULT_BUILD_TIMEOUT",
    "DEFAULT_CONTAINER_PORT",
    "DEFAULT_HEALTH_PATH",
    "DEFAULT_MAX_DEPLOY_DURATION",
    "DEFAULT_MIN_DOKKU_VERSION",
    "DEFAULT_RUNTIME_LOG_LINES",
    "DeployFailure",
    "DeployRequest",
    "DeployResult",
    "Dokku",
    "HEALTH_FAILED",
    "HEALTH_OK",
    "HEALTH_UNKNOWN",
    "IDENTITY_MISMATCH",
    "IDENTITY_UNAVAILABLE",
    "IDENTITY_UNKNOWN",
    "IDENTITY_UNVERIFIED",
    "IDENTITY_VERIFIED",
    "InspectRequest",
    "InspectResult",
    "LABEL_APP_ID",
    "LABEL_DOKKU_APP_NAME",
    "LABEL_SOURCE_DIGEST",
    "LABEL_SOURCE_VERSION",
    "LifecycleRequest",
    "MAX_RUNTIME_LOG_LINES",
    "NetworkMaintenanceRequest",
    "PROVIDER_APP_MARKER_KEY",
    "PROVIDER_APP_MAX_LEN",
    "PROVIDER_APP_PREFIX",
    "ProviderAssociationError",
    "ProviderCancelled",
    "ProviderCommandError",
    "ProviderError",
    "ProviderLifecycleUnconfigured",
    "ProviderNetworkPolicyUnconfigured",
    "ProviderTimeout",
    "ProviderUnsupported",
    "ROUTING_FAILED",
    "ROUTING_PENDING",
    "ROUTING_UNAVAILABLE",
    "ROUTING_UNKNOWN",
    "ROUTING_VERIFIED",
    "RUNTIME_BYTE_LIMIT",
    "ReuseUnavailable",
    "ReuseUnverified",
    "ResourceBounds",
    "RolloutConfig",
    "RoutingCheck",
    "ServingIdentity",
    "ServingIdentityError",
    "SourceIdentity",
    "STATUS_BUILDING",
    "STATUS_FAILED",
    "STATUS_PENDING",
    "STATUS_RUNNING",
    "candidate_check_json",
    "has_provider_app",
    "internal_app_hostname",
    "parse_dokku_version",
    "parse_runtime_networks",
    "prepare_handle",
    "require_app_handle",
    "require_managed_app",
    "require_runtime_workspace_network",
    "resolve_provider_app",
    "valid_app_id",
    "valid_provider_app_name",
    "version_at_least",
    "workspace_network_name",
]
