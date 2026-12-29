"""Load Easley's startup configuration from an environment file and environment.

Environment variables override the file. Pass a mapping to evaluate a separate
environment. Production domain validation uses the bundled public suffix list.
"""

import ipaddress
import logging
import math
import os
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from datetime import timedelta
from decimal import Decimal
from email import policy as email_policy
from pathlib import Path
from urllib.parse import urlsplit

from publicsuffixlist import PublicSuffixList

MAX_PLAIN_EMAIL_LENGTH = 254
"""Longest configured email address, matching the storage-side limit."""

MIN_SOURCE_READ_PROGRESS = 4
"""Smallest source read that advances across a four-byte UTF-8 character."""

MAX_SOURCE_MUTATIONS = 1 << 20
"""Upper bound for mutation keys retained by one source operation."""

_MAX_INT = 2**63 - 1
_MIN_INT = -(2**63)

_LOG = logging.getLogger(__name__)

# The bundled snapshot keeps startup offline and reproducible; update it by
# changing the locked dependency, never by fetching a list while serving.
_PUBLIC_SUFFIXES = PublicSuffixList()


class ConfigError(ValueError):
    """The startup configuration is missing, malformed or unsafe."""


@dataclass(slots=True)
class SMTP:
    """Outgoing mail settings. Dev prints mail instead of connecting."""

    host: str
    port: str
    user: str
    password: str = field(repr=False)
    sender: str
    tls: str


@dataclass(slots=True)
class SourceSubmission:
    """Source-submission lifetimes and resource bounds.

    Values are operator defaults, not verified connector capabilities.
    """

    transfer_bytes: int = 16384
    read_bytes: int = 16384
    metadata_items: int = 100
    tool_input_bytes: int = 131072
    tool_result_bytes: int = 262144

    staging_idle_ttl: timedelta = timedelta(hours=24)
    staging_max_ttl: timedelta = timedelta(hours=72)
    operation_ttl: timedelta = timedelta(hours=168)
    request_window: timedelta = timedelta(hours=24)
    cursor_ttl: timedelta = timedelta(minutes=15)

    read_deadline: timedelta = timedelta(seconds=10)
    reconcile_scan: timedelta = timedelta(seconds=1)
    reconcile_attempt: timedelta = timedelta(seconds=30)
    reconcile_max_backoff: timedelta = timedelta(seconds=30)

    min_free_bytes: int = 0

    max_mutations: int = 20000
    staging_bytes: int = 4 << 30
    staging_inodes: int = 400000
    max_active_operations: int = 64

    def with_defaults(self) -> "SourceSubmission":
        """Fill only zero bounds, leaving explicit negatives for ``validate``."""
        out = replace(self)
        for item in fields(self):
            if item.name == "min_free_bytes":
                continue
            current = getattr(out, item.name)
            zero = timedelta(0) if isinstance(current, timedelta) else 0
            if current == zero:
                setattr(out, item.name, getattr(_SOURCE_DEFAULTS, item.name))
        return out

    def validate(self) -> None:
        """Reject nonpositive, negative, overflowing and contradictory bounds."""
        if self.transfer_bytes < MIN_SOURCE_READ_PROGRESS:
            raise ConfigError(
                "config: SOURCE_TRANSFER_BYTES must be at least "
                f"{MIN_SOURCE_READ_PROGRESS} so a transfer can advance across a "
                f"four-byte UTF-8 character, got {self.transfer_bytes}"
            )
        if self.read_bytes < MIN_SOURCE_READ_PROGRESS:
            raise ConfigError(
                "config: SOURCE_READ_BYTES must be at least "
                f"{MIN_SOURCE_READ_PROGRESS} so a UTF-8 read can advance across a "
                f"four-byte character, got {self.read_bytes}"
            )
        if (
            self.metadata_items < 1
            or self.tool_input_bytes < 1
            or self.tool_result_bytes < 1
        ):
            raise ConfigError(
                "config: SOURCE_METADATA_ITEMS, SOURCE_TOOL_INPUT_BYTES and "
                "SOURCE_TOOL_RESULT_BYTES must be positive"
            )
        if self.max_mutations < 1 or self.max_mutations > MAX_SOURCE_MUTATIONS:
            raise ConfigError(
                f"config: SOURCE_MAX_MUTATIONS must be between 1 and "
                f"{MAX_SOURCE_MUTATIONS}, got {self.max_mutations}"
            )
        if (
            self.staging_idle_ttl <= timedelta(0)
            or self.staging_max_ttl <= timedelta(0)
            or self.operation_ttl <= timedelta(0)
            or self.request_window <= timedelta(0)
            or self.cursor_ttl <= timedelta(0)
            or self.read_deadline <= timedelta(0)
            or self.reconcile_scan <= timedelta(0)
            or self.reconcile_attempt <= timedelta(0)
            or self.reconcile_max_backoff <= timedelta(0)
        ):
            raise ConfigError(
                "config: source-submission timing bounds must be positive"
            )
        if self.staging_max_ttl < self.staging_idle_ttl:
            raise ConfigError(
                "config: SOURCE_STAGING_MAX_TTL "
                f"{_duration_string(self.staging_max_ttl)} must not be below "
                "SOURCE_STAGING_IDLE_TTL "
                f"{_duration_string(self.staging_idle_ttl)}"
            )
        if self.operation_ttl < self.request_window:
            raise ConfigError(
                "config: SOURCE_OPERATION_TTL "
                f"{_duration_string(self.operation_ttl)} must not be below "
                f"SOURCE_REQUEST_WINDOW {_duration_string(self.request_window)}"
            )
        if self.min_free_bytes < 0:
            raise ConfigError(
                f"config: SOURCE_MIN_FREE_BYTES must not be negative, got "
                f"{self.min_free_bytes}"
            )
        if (
            self.staging_bytes <= 0
            or self.staging_inodes <= 0
            or self.max_active_operations < 1
        ):
            raise ConfigError(
                "config: SOURCE_STAGING_BYTES, SOURCE_STAGING_INODES and "
                "SOURCE_MAX_ACTIVE_OPERATIONS must be positive"
            )


_SOURCE_DEFAULTS = SourceSubmission()


def default_source_submission() -> SourceSubmission:
    """Return a fresh copy of the approved source-submission defaults."""
    return SourceSubmission()


@dataclass(slots=True)
class AppBounds:
    """Per-app runtime limits applied through provider Docker options."""

    cpu: str
    memory: str
    pids: int
    storage: str


@dataclass(slots=True)
class CustomDomains:
    """Shared HTTPS integration and domain allocation limits."""

    zone_id: str
    api_token: str = field(repr=False)
    routing_target: str
    workspace_limit: int
    installation_limit: int

    @property
    def configured(self) -> bool:
        """Report whether custom-domain provisioning has shared credentials."""
        return bool(self.zone_id and self.api_token and self.routing_target)


@dataclass(slots=True)
class Config:
    """Validated startup configuration."""

    env: str
    base_url: str
    site_domain: str
    site_port: str
    listen_http: str
    behind_proxy: bool
    db_path: str
    sources_dir: str
    data_dir: str
    submissions_dir: str
    source_submission: SourceSubmission
    app_bounds: AppBounds
    worker_port_min: int
    worker_port_max: int
    workspace_app_limit: int
    workspace_member_limit: int
    custom_domains: CustomDomains
    smtp: SMTP
    public_signup_enabled: bool
    admin_emails: tuple[str, ...]
    protocol_allowed_origins: tuple[str, ...]
    dev_token: str = field(repr=False)
    dev_email: str
    dev_workspace_domain: str
    session_ttl: timedelta
    login_ttl: timedelta
    access_ttl: timedelta
    refresh_ttl: timedelta
    rate_ip_per_minute: int
    rate_email_per_hour: int
    log_level: str
    activity_retention: timedelta
    activity_max_events_per_workspace: int
    activity_queue_size: int
    build_concurrency: int
    source_url: str = ""
    install_guide_url: str = ""

    @property
    def is_dev(self) -> bool:
        """Report whether development behavior and plain HTTP are enabled."""
        return self.env == "dev"

    def is_admin(self, email: str) -> bool:
        """Report whether ``email`` exactly matches a configured operator."""
        if not email:
            return False
        folded = email.casefold()
        return any(folded == allowed.casefold() for allowed in self.admin_emails)

    @property
    def serving_scheme(self) -> str:
        """Return the scheme used for app origins."""
        scheme, separator, _ = self.base_url.partition("://")
        return scheme if separator else "http"

    @property
    def apps_base_url(self) -> str:
        """Return the serving root origin without an app label."""
        port = f":{self.site_port}" if self.site_port else ""
        return f"{self.serving_scheme}://{self.site_domain}{port}"

    def site_origin(self, label: str) -> str:
        """Return the root origin for an app label."""
        port = f":{self.site_port}" if self.site_port else ""
        return f"{self.serving_scheme}://{label}.{self.site_domain}{port}"

    @property
    def mcp_resource(self) -> str:
        """Return the OAuth resource indicator for the MCP endpoint."""
        return f"{self.base_url}/mcp"

    @property
    def api_resource(self) -> str:
        """Return the OAuth resource indicator for ``/api/v1``."""
        return f"{self.base_url}/api"


def load_config(
    path: Path | None, environ: Mapping[str, str] | None = None
) -> Config:
    """Load and validate configuration.

    ``path`` may be ``None`` for process-only configuration. Entries already in
    ``environ`` win over file entries; when it is ``None`` the current process
    environment is used. Raises :class:`ConfigError` for invalid active settings
    before any listener, database or provider resource is created.
    """
    process_env = dict(os.environ) if environ is None else dict(environ)
    file_env = _load_env_file(path, process_env)
    env = {**file_env, **process_env}
    _warn_removed_settings(env)

    environment = _get(env, "EASLEY_ENV", "dev")
    if environment not in ("dev", "prod"):
        raise ConfigError(
            f'config: EASLEY_ENV must be dev or prod, got "{environment}"'
        )
    dev = environment == "dev"

    raw_base_url = _get(
        env, "BASE_URL", "http://localhost:8080" if dev else ""
    ).strip()
    if not raw_base_url:
        raise ConfigError("config: BASE_URL is required")
    base_url = _canonical_origin("BASE_URL", raw_base_url, dev)
    source_url = _load_public_link(env, "EASLEY_SOURCE_URL")
    install_guide_url = _load_public_link(env, "EASLEY_INSTALL_GUIDE_URL")
    protocol_origins = _origin_list(
        "PROTOCOL_ALLOWED_ORIGINS",
        _get(env, "PROTOCOL_ALLOWED_ORIGINS", ""),
        dev,
    )

    site_domain = _get(env, "SITE_DOMAIN", "lvh.me" if dev else "").strip().lower()
    if not site_domain:
        raise ConfigError("config: SITE_DOMAIN is required")
    if not _valid_bare_host(site_domain):
        raise ConfigError(
            "config: SITE_DOMAIN must be a bare lowercase hostname without a "
            f'scheme, port or path, got "{site_domain}"'
        )

    site_port = _get(env, "SITE_PORT", "8080" if dev else "")
    if not dev and site_port:
        raise ConfigError("config: SITE_PORT must be empty in prod")

    smtp_host = _get(env, "SMTP_HOST", "")
    smtp_sender = _get(env, "SMTP_FROM", "")
    smtp_port = _get(env, "SMTP_PORT", "587")
    if not dev:
        if not smtp_host:
            raise ConfigError("config: SMTP_HOST is required in prod")
        _validate_smtp_host(smtp_host)
        smtp_port = _validate_smtp_port(smtp_port)
        if not smtp_sender:
            raise ConfigError("config: SMTP_FROM is required in prod")
        _validate_smtp_sender(smtp_sender)
    smtp_tls = _get(env, "SMTP_TLS", "starttls")
    if smtp_tls not in ("starttls", "implicit", "none"):
        if not dev:
            raise ConfigError(
                "config: SMTP_TLS must be starttls, implicit or none"
            )
        _LOG.warning(
            "config: invalid setting uses its default; SMTP is unused in dev; "
            "key=SMTP_TLS default=starttls"
        )
        smtp_tls = "starttls"

    admin_emails = tuple(_split_list(_get(env, "ADMIN_EMAILS", "").lower()))
    for email in admin_emails:
        if (
            not _is_plain_email(email)
            or "*" in email
            or email.encode("utf-8").rfind(b"@") > 64
        ):
            raise ConfigError(
                "config: ADMIN_EMAILS must contain plain email addresses with "
                "local parts of at most 64 bytes, without wildcards"
            )

    behind_proxy = _bool_value(
        env, "BEHIND_PROXY", "false" if dev else "true"
    )
    listen_http = _get(env, "LISTEN_HTTP", "127.0.0.1:8080")

    session_ttl = _positive_duration(env, "SESSION_TTL", timedelta(hours=168))
    login_ttl = _positive_duration(env, "LOGIN_TTL", timedelta(minutes=15))
    access_ttl = _positive_duration(env, "ACCESS_TTL", timedelta(hours=1))
    refresh_ttl = _positive_duration(env, "REFRESH_TTL", timedelta(hours=720))
    rate_ip = _positive_int(env, "RATE_IP_PER_MINUTE", 600)
    rate_email = _positive_int(env, "RATE_EMAIL_PER_HOUR", 60)
    worker_port_min = _positive_int(env, "WORKER_PORT_MIN", 20000)
    worker_port_max = _positive_int(env, "WORKER_PORT_MAX", 29999)
    if worker_port_min > worker_port_max:
        raise ConfigError(
            f"config: WORKER_PORT_MIN {worker_port_min} is greater than "
            f"WORKER_PORT_MAX {worker_port_max}"
        )

    workspace_app_limit = _positive_int(env, "WORKSPACE_APP_LIMIT", 3)
    workspace_member_limit = _positive_int(env, "WORKSPACE_MEMBER_LIMIT", 3)

    control_host = urlsplit(base_url).hostname or ""
    custom_domains = _load_custom_domains(env, control_host, site_domain)

    app_cpu = _positive_float(env, "APP_CPU_LIMIT", "0.5")
    app_memory = _docker_size(env, "APP_MEMORY_LIMIT", "512m")
    app_pids = _positive_int(env, "APP_PIDS_LIMIT", 256)
    app_storage = _get(env, "APP_STORAGE_LIMIT", "")
    if app_storage:
        _validate_docker_size("APP_STORAGE_LIMIT", app_storage)

    sources_dir = _get(
        env, "SOURCES_DIR", "./data/sources" if dev else "/var/lib/easley/sources"
    )
    if not sources_dir:
        raise ConfigError("config: SOURCES_DIR is required")
    data_dir = _get(
        env, "DATA_DIR", "./data/data" if dev else "/var/lib/easley/data"
    )
    if not data_dir:
        raise ConfigError("config: DATA_DIR is required")
    submissions_dir = _get(
        env,
        "SUBMISSIONS_DIR",
        "./data/submissions" if dev else "/var/lib/easley/submissions",
    )
    if not submissions_dir:
        raise ConfigError("config: SUBMISSIONS_DIR is required")
    _validate_submissions_root(submissions_dir, sources_dir, data_dir)

    defaults = default_source_submission()
    submission = replace(
        defaults,
        transfer_bytes=_positive_int(env, "SOURCE_TRANSFER_BYTES", defaults.transfer_bytes),
        read_bytes=_positive_int(env, "SOURCE_READ_BYTES", defaults.read_bytes),
        metadata_items=_positive_int(
            env, "SOURCE_METADATA_ITEMS", defaults.metadata_items
        ),
        tool_input_bytes=_positive_int(
            env, "SOURCE_TOOL_INPUT_BYTES", defaults.tool_input_bytes
        ),
        tool_result_bytes=_positive_int(
            env, "SOURCE_TOOL_RESULT_BYTES", defaults.tool_result_bytes
        ),
        staging_idle_ttl=_positive_duration(
            env, "SOURCE_STAGING_IDLE_TTL", defaults.staging_idle_ttl
        ),
        staging_max_ttl=_positive_duration(
            env, "SOURCE_STAGING_MAX_TTL", defaults.staging_max_ttl
        ),
        operation_ttl=_positive_duration(
            env, "SOURCE_OPERATION_TTL", defaults.operation_ttl
        ),
        request_window=_positive_duration(
            env, "SOURCE_REQUEST_WINDOW", defaults.request_window
        ),
        cursor_ttl=_positive_duration(env, "SOURCE_CURSOR_TTL", defaults.cursor_ttl),
        read_deadline=_positive_duration(
            env, "SOURCE_READ_DEADLINE", defaults.read_deadline
        ),
        reconcile_scan=_positive_duration(
            env, "SOURCE_RECONCILE_SCAN", defaults.reconcile_scan
        ),
        reconcile_attempt=_positive_duration(
            env, "SOURCE_RECONCILE_ATTEMPT", defaults.reconcile_attempt
        ),
        reconcile_max_backoff=_positive_duration(
            env, "SOURCE_RECONCILE_MAX_BACKOFF", defaults.reconcile_max_backoff
        ),
        min_free_bytes=_non_negative_int(
            env, "SOURCE_MIN_FREE_BYTES", defaults.min_free_bytes
        ),
        max_mutations=_positive_int(env, "SOURCE_MAX_MUTATIONS", defaults.max_mutations),
        staging_bytes=_positive_int(
            env, "SOURCE_STAGING_BYTES", defaults.staging_bytes
        ),
        staging_inodes=_positive_int(
            env, "SOURCE_STAGING_INODES", defaults.staging_inodes
        ),
        max_active_operations=_positive_int(
            env, "SOURCE_MAX_ACTIVE_OPERATIONS", defaults.max_active_operations
        ),
    )
    submission.validate()

    activity_retention_days = _positive_int(env, "ACTIVITY_RETENTION_DAYS", 30)
    activity_max_events = _positive_int(
        env, "ACTIVITY_MAX_EVENTS_PER_WORKSPACE", 200000
    )
    activity_queue_size = _positive_int(env, "ACTIVITY_QUEUE_SIZE", 4096)
    build_concurrency = _positive_int(env, "BUILD_CONCURRENCY", 2)

    log_level = _get(env, "LOG_LEVEL", "info").lower()
    if log_level not in ("debug", "info", "warn", "error"):
        _LOG.warning(
            "config: invalid setting uses its default; key=LOG_LEVEL default=info"
        )
        log_level = "info"

    dev_token = _get(env, "DEV_TOKEN", "")
    dev_email = _get(env, "DEV_EMAIL", "")
    dev_workspace_domain = _get(env, "DEV_WORKSPACE_DOMAIN", "")
    if dev and dev_token:
        if not dev_email:
            raise ConfigError("config: DEV_EMAIL is required when DEV_TOKEN is set")
        if not dev_workspace_domain:
            raise ConfigError(
                "config: DEV_WORKSPACE_DOMAIN is required when DEV_TOKEN is set"
            )
        want_domain = _email_domain(dev_email)
        if not want_domain:
            raise ConfigError(
                f'config: DEV_EMAIL "{dev_email}" has no domain part'
            )
        if dev_workspace_domain != want_domain:
            raise ConfigError(
                f'config: DEV_WORKSPACE_DOMAIN must be "{want_domain}" '
                f'(domain of DEV_EMAIL), got "{dev_workspace_domain}"'
            )

    if not dev:
        if _registrable_domain(site_domain) is None:
            raise ConfigError(
                "config: SITE_DOMAIN must be a registrable public domain in prod: "
                f'"{site_domain}" is not a registrable public domain'
            )
        if smtp_tls == "none":
            raise ConfigError("config: SMTP_TLS must not be none in prod")
        if dev_token:
            raise ConfigError("config: DEV_TOKEN must not be set in prod")
        if not behind_proxy:
            raise ConfigError(
                "config: BEHIND_PROXY must be true in prod (Easley runs behind a "
                "TLS-terminating proxy such as Cloudflare Tunnel)"
            )
        if not _is_loopback_listen(listen_http):
            raise ConfigError(
                "config: LISTEN_HTTP must bind a loopback address in prod, got "
                f'"{listen_http}"'
            )

    public_signup_enabled = _bool_value(env, "PUBLIC_SIGNUP_ENABLED", "true")
    if not dev and "PUBLIC_SIGNUP_ENABLED" not in env:
        _LOG.warning(
            "config: PUBLIC_SIGNUP_ENABLED is not set; public workspace signup "
            "remains enabled in prod"
        )

    return Config(
        env=environment,
        base_url=base_url,
        site_domain=site_domain,
        site_port=site_port,
        listen_http=listen_http,
        behind_proxy=behind_proxy,
        db_path=_get(
            env, "DB_PATH", "./data/easley.db" if dev else "/var/lib/easley/easley.db"
        ),
        sources_dir=sources_dir,
        data_dir=data_dir,
        submissions_dir=submissions_dir,
        source_submission=submission,
        app_bounds=AppBounds(
            cpu=app_cpu,
            memory=app_memory,
            pids=app_pids,
            storage=app_storage,
        ),
        worker_port_min=worker_port_min,
        worker_port_max=worker_port_max,
        workspace_app_limit=workspace_app_limit,
        workspace_member_limit=workspace_member_limit,
        custom_domains=custom_domains,
        smtp=SMTP(
            host=smtp_host,
            port=smtp_port,
            user=_get(env, "SMTP_USER", ""),
            password=_get(env, "SMTP_PASS", ""),
            sender=smtp_sender,
            tls=smtp_tls,
        ),
        public_signup_enabled=public_signup_enabled,
        admin_emails=admin_emails,
        protocol_allowed_origins=protocol_origins,
        dev_token=dev_token,
        dev_email=dev_email,
        dev_workspace_domain=dev_workspace_domain,
        session_ttl=session_ttl,
        login_ttl=login_ttl,
        access_ttl=access_ttl,
        refresh_ttl=refresh_ttl,
        rate_ip_per_minute=rate_ip,
        rate_email_per_hour=rate_email,
        log_level=log_level,
        activity_retention=timedelta(days=activity_retention_days),
        activity_max_events_per_workspace=activity_max_events,
        activity_queue_size=activity_queue_size,
        build_concurrency=build_concurrency,
        source_url=source_url,
        install_guide_url=install_guide_url,
    )


@dataclass(frozen=True, slots=True)
class _RemovedSetting:
    key: str
    reason: str


_REMOVED_SETTINGS = (
    _RemovedSetting(
        "ANTHROPIC_CIDR",
        "built-in MCP IP filtering was removed; MCP clients authenticate with "
        "OAuth; configure network restrictions at the firewall or reverse proxy",
    ),
    _RemovedSetting(
        "ENFORCE_IP_ALLOWLIST",
        "built-in MCP IP filtering was removed; MCP clients authenticate with "
        "OAuth; configure network restrictions at the firewall or reverse proxy",
    ),
    _RemovedSetting(
        "OAUTH_REDIRECT_ALLOWLIST",
        "OAuth clients register their own redirect URIs; Easley validates the "
        "registered set",
    ),
    _RemovedSetting(
        "API_ENABLED", "the management API is always registered at /api/v1"
    ),
    _RemovedSetting(
        "SOURCE_SUBMISSION_ENABLED",
        "every source write uses the common submission protocol",
    ),
    _RemovedSetting("PER_APP_ORIGINS", "every app is served from its own root origin"),
    _RemovedSetting(
        "SITE_HOST_MODE",
        "every app is served from its own root origin and identities are never "
        "decoded from hostnames",
    ),
    _RemovedSetting(
        "WORKSPACE_APP_NETWORK", "workspace app networking is enforced unconditionally"
    ),
    _RemovedSetting(
        "APP_EGRESS_DENY_PRIVATE",
        "the private-egress denial policy is enforced unconditionally",
    ),
    _RemovedSetting(
        "SECRET_STORE_ENABLED", "app secrets are managed directly through Dokku config"
    ),
    _RemovedSetting(
        "SECRET_MASTER_KEY_FILE",
        "app secrets are managed directly through Dokku config; Easley stores no "
        "secret values",
    ),
    _RemovedSetting(
        "SECRET_MAX_VALUE_BYTES",
        "app secrets are managed directly through Dokku config",
    ),
    _RemovedSetting(
        "SITES_DIR", "use SOURCES_DIR; existing data is not moved automatically"
    ),
    _RemovedSetting(
        "PROJECTS_DIR", "use DATA_DIR; existing data is not moved automatically"
    ),
    _RemovedSetting(
        "DOKKU_SCRIPT",
        "private routing is built into the provider adapter; remove the obsolete "
        "script path",
    ),
)


def _warn_removed_settings(env: Mapping[str, str]) -> None:
    for setting in _REMOVED_SETTINGS:
        if not _get(env, setting.key, "").strip():
            continue
        _LOG.warning(
            "config: obsolete setting is ignored; remove it from the environment "
            "file and service environment; key=%s reason=%s",
            setting.key,
            setting.reason,
        )


def _load_env_file(
    path: Path | None, environ: Mapping[str, str]
) -> dict[str, str]:
    if path is None or str(path) == "":
        return {}
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ConfigError(f"config: read env file: {exc}") from exc

    values: dict[str, str] = {}
    for line_number, raw_line in enumerate(data.split(b"\n"), start=1):
        line = raw_line.decode("utf-8", "replace").strip()
        if not line or line.startswith("#"):
            continue
        key, separator, raw_value = line.partition("=")
        key = key.strip()
        value = _strip_quotes(raw_value.strip()) if separator else ""
        if (
            not separator
            or not _ENV_KEY_RE.fullmatch(key)
            or "\x00" in key
            or "\x00" in value
        ):
            _LOG.warning(
                "config: invalid env file entry is ignored; line=%d", line_number
            )
            continue
        if key in environ or key in values:
            continue
        values[key] = value
    return values


def _strip_quotes(value: str) -> str:
    if (
        len(value) >= 2
        and value[0] == value[-1]
        and value[0] in ("'", '"')
    ):
        return value[1:-1]
    return value


def _get(env: Mapping[str, str], key: str, default: str) -> str:
    return env[key] if key in env else default


def _split_list(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _positive_duration(
    env: Mapping[str, str], key: str, default: timedelta
) -> timedelta:
    raw = _get(env, key, _duration_string(default))
    try:
        value = _parse_duration(raw)
    except ValueError:
        raise ConfigError(f"config: {key} must be a duration") from None
    if value <= timedelta(0):
        raise ConfigError(f"config: {key} must be positive, got {raw}")
    return value


def _parse_duration(raw: str) -> timedelta:
    if raw == "0":
        return timedelta(0)
    index = 0
    sign = 1
    if raw[:1] in ("+", "-"):
        sign = -1 if raw[0] == "-" else 1
        index = 1
    if index >= len(raw):
        raise ValueError("missing duration")
    total = Decimal(0)
    while index < len(raw):
        match = _DURATION_PART_RE.match(raw, index)
        if match is None:
            raise ValueError("invalid duration")
        total += Decimal(match.group("number")) * _UNIT_NANOSECONDS[
            match.group("unit")
        ]
        index = match.end()
    nanoseconds = int(total) * sign
    if abs(nanoseconds) > _MAX_INT:
        raise ValueError("duration overflow")
    return timedelta(microseconds=nanoseconds / 1000)


def _duration_string(value: timedelta) -> str:
    """Format a duration with the units accepted in the environment file."""
    microseconds = value // timedelta(microseconds=1)
    sign = "-" if microseconds < 0 else ""
    microseconds = abs(microseconds)
    if not microseconds:
        return "0ns"
    if microseconds < 1_000:
        return f"{sign}{microseconds}µs"
    if microseconds < 1_000_000:
        return f"{sign}{microseconds // 1_000}ms"
    hours, remainder = divmod(microseconds // 1_000_000, 3600)
    minutes, seconds = divmod(remainder, 60)
    out = ""
    if hours:
        out += f"{hours}h"
    if hours or minutes:
        out += f"{minutes}m"
    return f"{sign}{out}{seconds}s"


def _parse_integer(key: str, raw: str) -> int:
    if not _INTEGER_RE.fullmatch(raw):
        raise ConfigError(f"config: {key} must be an integer")
    value = int(raw)
    if value < _MIN_INT or value > _MAX_INT:
        raise ConfigError(f"config: {key} must be an integer")
    return value


def _non_negative_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = _get(env, key, str(default))
    value = _parse_integer(key, raw)
    if value < 0:
        raise ConfigError(f"config: {key} must not be negative, got {raw}")
    return value


def _positive_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = _get(env, key, str(default))
    value = _parse_integer(key, raw)
    if value <= 0:
        raise ConfigError(f"config: {key} must be positive, got {raw}")
    return value


def _positive_float(env: Mapping[str, str], key: str, default: str) -> str:
    raw = _get(env, key, default)
    if not _DECIMAL_RE.fullmatch(raw):
        raise ConfigError(f"config: {key} must be a decimal number")
    value = float(raw)
    if not math.isfinite(value) or value <= 0:
        raise ConfigError(f"config: {key} must be positive, got {raw}")
    return raw


def _docker_size(env: Mapping[str, str], key: str, default: str) -> str:
    return _validate_docker_size(key, _get(env, key, default))


def _validate_docker_size(key: str, value: str) -> str:
    match = _DOCKER_SIZE_RE.fullmatch(value)
    if match is None:
        raise ConfigError(
            f"config: {key} must be a positive size such as 512m or 1g, got "
            f'"{value}"'
        )
    amount = int(match.group(1))
    if amount <= 0 or amount > _MAX_INT:
        raise ConfigError(
            f"config: {key} must be a positive size such as 512m or 1g, got "
            f'"{value}"'
        )
    return value


def _bool_value(env: Mapping[str, str], key: str, default: str) -> bool:
    raw = _get(env, key, default)
    if raw in ("1", "t", "T", "TRUE", "true", "True"):
        return True
    if raw in ("0", "f", "F", "FALSE", "false", "False"):
        return False
    raise ConfigError(f"config: {key} must be a bool")


def _origin_list(key: str, raw: str, dev: bool) -> tuple[str, ...]:
    parts = _split_list(raw)
    if not parts:
        return ()
    seen: set[str] = set()
    origins: list[str] = []
    for part in parts:
        origin = _canonical_origin(key, part, dev)
        if origin in seen:
            continue
        seen.add(origin)
        origins.append(origin)
    return tuple(origins)


def _canonical_origin(key: str, raw: str, dev: bool) -> str:
    safe = _origin_diagnostic(raw)
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ConfigError(f"config: {key} must be a canonical origin") from None

    if scheme not in ("http", "https"):
        raise ConfigError(f"config: {key} must use http or https")
    if "@" in parsed.netloc or parsed.username is not None:
        raise ConfigError(f'config: {key} must not include userinfo, got "{safe}"')
    if "?" in raw:
        raise ConfigError(f'config: {key} must not include a query, got "{safe}"')
    if parsed.fragment:
        raise ConfigError(f'config: {key} must not include a fragment, got "{safe}"')
    if parsed.path not in ("", "/"):
        raise ConfigError(f'config: {key} must not include a path, got "{safe}"')
    if not host:
        raise ConfigError(f'config: {key} must include a host, got "{safe}"')
    if parsed.netloc.endswith(":"):
        raise ConfigError(f'config: {key} has an empty port, got "{safe}"')
    if host.endswith("."):
        raise ConfigError(f'config: {key} must not end with a dot, got "{safe}"')

    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped

    if address is not None:
        if not dev or not address.is_loopback:
            raise ConfigError(
                f'config: {key} must use a DNS hostname, got "{safe}"'
            )
    else:
        if not _valid_bare_host(host):
            raise ConfigError(f'config: {key} has an invalid host, got "{safe}"')
        if _numeric_last_label(host):
            raise ConfigError(
                f'config: {key} must use a public domain, got "{safe}"'
            )
        if not dev and _registrable_domain(host) is None:
            raise ConfigError(
                f'config: {key} must use a public domain in prod: "{host}" is '
                "not a registrable public domain"
            )

    if not dev and scheme != "https":
        raise ConfigError(
            f'config: {key} must be an https origin in prod, got "{safe}"'
        )
    if (
        scheme == "http"
        and host != "localhost"
        and not (address is not None and address.is_loopback)
    ):
        raise ConfigError(
            f'config: {key} allows plain HTTP only on a loopback host, got "{safe}"'
        )

    if port is not None:
        if port < 1 or port > 65535:
            raise ConfigError(
                f'config: {key} has an invalid port, got "{safe}"'
            )
        if (scheme == "https" and port == 443) or (
            scheme == "http" and port == 80
        ):
            port = None

    if address is not None:
        host_part = (
            f"[{address.compressed}]"
            if address.version == 6
            else address.compressed
        )
    else:
        host_part = host
    origin = f"{scheme}://{host_part}"
    if port is not None:
        origin += f":{port}"
    return origin


def _origin_diagnostic(raw: str) -> str:
    prefix, separator, rest = raw.partition("://")
    prefix = f"{prefix}{separator}" if separator else ""
    if "@" in rest:
        _, _, after_at = rest.rpartition("@")
        rest = f"[redacted]@{after_at}"
    cut = len(rest)
    for character in "/?#":
        position = rest.find(character)
        if position != -1:
            cut = min(cut, position)
    if cut < len(rest):
        rest = f"{rest[:cut]}..."
    return f"{prefix}{rest}"


def _valid_bare_host(host: str) -> bool:
    return (
        host.isascii()
        and len(host) <= 253
        and _BARE_HOST_RE.fullmatch(host) is not None
    )


def _numeric_last_label(host: str) -> bool:
    label = host.rsplit(".", 1)[-1]
    return bool(label) and label.isascii() and label.isdigit()


def _registrable_domain(host: str) -> str | None:
    """Return the effective TLD plus one label, or ``None`` for a bare suffix."""
    if not _valid_bare_host(host) or _numeric_last_label(host):
        return None
    return _PUBLIC_SUFFIXES.privatesuffix(host)


def _is_loopback_listen(address: str) -> bool:
    if address.startswith("["):
        end = address.find("]")
        if end == -1 or end + 1 >= len(address) or address[end + 1] != ":":
            return False
        host = address[1:end]
    else:
        host, separator, _ = address.rpartition(":")
        if not separator:
            return False
    if not host:
        return False
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        parsed = parsed.ipv4_mapped
    return parsed.is_loopback


def _validate_submissions_root(
    submissions: str, sources: str, data: str
) -> None:
    root = _absolute_clean(submissions)
    for key, value in (("SOURCES_DIR", sources), ("DATA_DIR", data)):
        if not value:
            continue
        other = _absolute_clean(value)
        if _paths_overlap(root, other):
            raise ConfigError(
                f'config: SUBMISSIONS_DIR "{submissions}" must be separate from '
                f'{key} "{value}"'
            )


def _absolute_clean(value: str) -> str:
    return os.path.normpath(os.path.abspath(value))


def _paths_overlap(first: str, second: str) -> bool:
    if first == second:
        return True
    separator = os.sep
    return first.startswith(second + separator) or second.startswith(
        first + separator
    )


def _load_custom_domains(
    env: Mapping[str, str], control_host: str, site_domain: str
) -> CustomDomains:
    workspace_limit = _positive_int(env, "WORKSPACE_DOMAIN_LIMIT", 6)
    installation_limit = _positive_int(env, "CUSTOM_DOMAIN_LIMIT", 100)
    zone_id = _get(env, "CLOUDFLARE_ZONE_ID", "")
    api_token = _get(env, "CLOUDFLARE_API_TOKEN", "")
    routing_target = _get(env, "CUSTOM_DOMAIN_TARGET", "")
    custom = CustomDomains(
        zone_id=zone_id,
        api_token=api_token,
        routing_target=routing_target,
        workspace_limit=workspace_limit,
        installation_limit=installation_limit,
    )
    if not zone_id and not api_token and not routing_target:
        return custom
    if not custom.configured:
        raise ConfigError(
            "config: custom domains require CLOUDFLARE_ZONE_ID, "
            "CLOUDFLARE_API_TOKEN and CUSTOM_DOMAIN_TARGET together"
        )
    if _CLOUDFLARE_ZONE_RE.fullmatch(zone_id) is None:
        raise ConfigError(
            "config: CLOUDFLARE_ZONE_ID must contain 32 hexadecimal characters"
        )
    if any(not ("!" <= character <= "~") for character in api_token):
        raise ConfigError(
            "config: CLOUDFLARE_API_TOKEN must contain only printable ASCII "
            "characters without spaces"
        )
    if (
        not _valid_bare_host(routing_target)
        or routing_target != routing_target.lower()
        or _parse_ip(routing_target) is not None
        or routing_target.endswith((".internal", ".localhost", ".local"))
    ):
        raise ConfigError(
            "config: CUSTOM_DOMAIN_TARGET must be a lowercase public hostname "
            "without a scheme, port or path"
        )
    if _registrable_domain(routing_target) is None:
        raise ConfigError(
            "config: CUSTOM_DOMAIN_TARGET must have a registrable public domain"
        )
    if routing_target.casefold() in (
        control_host.casefold(),
        site_domain.casefold(),
    ):
        raise ConfigError(
            "config: CUSTOM_DOMAIN_TARGET must differ from the control host and "
            "SITE_DOMAIN"
        )
    return custom


def _load_public_link(env: Mapping[str, str], key: str) -> str:
    raw = _get(env, key, "").strip()
    if not raw:
        return ""
    error = ConfigError(
        f"config: {key} must be an absolute HTTPS URL with a "
        "public hostname and no credentials, query or fragment"
    )
    if _contains_header_control(raw) or any(character.isspace() for character in raw):
        raise error
    try:
        parsed = urlsplit(raw)
        parsed.port
    except ValueError:
        raise error from None
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "?" in raw
        or "#" in raw
        or parsed.netloc.endswith(":")
        or "\\" in parsed.netloc
    ):
        raise error
    host = parsed.hostname or ""
    if (
        not host
        or not _valid_bare_host(host)
        or _numeric_last_label(host)
        or _registrable_domain(host) is None
    ):
        raise error
    return raw


def _validate_smtp_host(host: str) -> None:
    if (
        not host
        or not host.isascii()
        or len(host) > 253
        or any(ord(character) <= 0x20 or ord(character) == 0x7F for character in host)
    ):
        raise ConfigError(
            "config: SMTP_HOST must be a usable hostname or IP address"
        )
    if _parse_ip(host) is None and (
        not _valid_bare_host(host.lower()) or _numeric_last_label(host.lower())
    ):
        raise ConfigError(
            "config: SMTP_HOST must be a usable hostname or IP address"
        )


def _validate_smtp_port(port: str) -> str:
    error = ConfigError(
        "config: SMTP_PORT must be an ASCII decimal port in 1..65535"
    )
    if _SMTP_PORT_RE.fullmatch(port) is None:
        raise error
    normalized = port.lstrip("0")
    if not normalized or len(normalized) > 5:
        raise error
    if not 1 <= int(normalized) <= 65535:
        raise error
    return normalized


def _validate_smtp_sender(sender: str) -> None:
    error = ConfigError(
        "config: SMTP_FROM must be one valid sender mailbox without control "
        "characters or extra headers"
    )
    if not sender or _contains_header_control(sender):
        raise error
    try:
        header = email_policy.default.header_factory("From", sender)
    except Exception:
        raise error from None
    groups = getattr(header, "groups", ())
    addresses = getattr(header, "addresses", ())
    if (
        header.defects
        or len(groups) != 1
        or groups[0].display_name is not None
        or len(addresses) != 1
    ):
        raise error
    address = addresses[0]
    local, _, domain = address.addr_spec.rpartition("@")
    if (
        not address.username
        or len(local.encode("utf-8")) > 64
        or len(address.addr_spec.encode("utf-8")) > 254
        or not _valid_smtp_sender_domain(domain)
    ):
        raise error


def _valid_smtp_sender_domain(domain: str) -> bool:
    if domain.startswith("[") and domain.endswith("]"):
        literal = domain[1:-1]
        if literal[:5].lower() == "ipv6:":
            return isinstance(_parse_ip(literal[5:]), ipaddress.IPv6Address) and "%" not in literal
        return isinstance(_parse_ip(literal), ipaddress.IPv4Address)
    return _valid_bare_host(domain.lower())


def _contains_header_control(value: str) -> bool:
    for character in value:
        category = unicodedata.category(character)
        if category.startswith("C") or category in ("Zl", "Zp"):
            return True
    return False


def _is_plain_email(value: str) -> bool:
    if not value or len(value.encode("utf-8")) > MAX_PLAIN_EMAIL_LENGTH:
        return False
    if any(
        character.isspace() or character in '<>,;:"()[]\\'
        for character in value
    ):
        return False
    if value.count("@") != 1:
        return False
    local, _, domain = value.partition("@")
    if (
        not local
        or not domain
        or local.startswith(".")
        or local.endswith(".")
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in domain
    ):
        return False
    return all(
        character.isalnum() or character == "-"
        for character in domain.replace(".", "")
    )


def _email_domain(email: str) -> str:
    local, separator, domain = email.rpartition("@")
    if not separator or not local or not domain:
        return ""
    return domain.lower()


def _parse_ip(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


_ENV_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
_BARE_HOST_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*",
    re.ASCII,
)
_INTEGER_RE = re.compile(r"[+-]?[0-9]+", re.ASCII)
_SMTP_PORT_RE = re.compile(r"[0-9]+", re.ASCII)
_DECIMAL_RE = re.compile(
    r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?",
    re.ASCII,
)
_DOCKER_SIZE_RE = re.compile(r"([0-9]+)(?:[kKmMgG][bB]?)?", re.ASCII)
_CLOUDFLARE_ZONE_RE = re.compile(r"[0-9a-fA-F]{32}", re.ASCII)
_DURATION_PART_RE = re.compile(
    r"(?P<number>[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
    r"(?P<unit>ns|us|µs|μs|ms|s|m|h)"
)
_UNIT_NANOSECONDS = {
    "ns": 1,
    "us": 1_000,
    "µs": 1_000,
    "μs": 1_000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60_000_000_000,
    "h": 3_600_000_000_000,
}
