"""Custom-domain orchestration over the transactional store.

External DNS, provider and HTTPS calls are injected and always run outside
store transactions. Any missing adapter fails closed with a typed, temporary
error; this module performs no network I/O on its own.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

from .dnsproof import (
    DNSResolver,
    OwnershipClaim,
    OwnershipVerifier,
    new_ownership_claim,
)
from .errors import (
    Code,
    Problem,
    is_code,
    problem,
    temporary,
    temporary_problem,
)
from .hostname import (
    HostnamePolicy,
    claim_record_name,
    is_root_hostname,
    normalize_hostname,
    relative_dns_name,
    www_hostname,
)
from .provider import Provider, Registration, RegistrationRequest
from .route import (
    RouteExpectation,
    RouteProof,
    RouteVerifier,
    proof_for,
)
from .setup import DNSInspection, SETUP_PROVIDERS, SetupDNS, inspect_dns
from .status import (
    DNSInstruction,
    InstructionPurpose,
    PublicPhase,
    PublicReason,
    PublicState,
    attention_ssl_status,
    attention_status,
    map_registration,
    routing_instruction,
    validation_caa,
)
from .store import (
    CREATE_AMBIGUOUS,
    CREATE_ATTEMPTED,
    CREATE_NONE,
    CREATE_OWNED,
    DEFAULT_CUSTOM_DOMAIN_LIMIT,
    DNS_PROVIDER_CLOUDFLARE,
    DNS_PROVIDER_OTHER,
    INTENT_CONNECT,
    INTENT_NONE,
    INTENT_PREPARE,
    ROLE_PRIMARY,
    ROLE_WWW,
    SERVING_EVIDENCE_TTL,
    AcquireCleanup,
    AcquireLease,
    Cleanup,
    Conflict,
    ConnectDomain,
    CreateDraft,
    DisconnectDomain,
    Domain,
    DomainStore,
    DraftExpired,
    Forbidden,
    Group,
    HostnameTaken,
    LeaseHeld,
    LimitReached,
    NotFound,
    NotVerified,
    Observation,
    PolicyDisabled,
    RemoveDomain,
    SelectApp,
    ServingEvidence,
    SetDNSProvider,
    Stale,
    StoreError,
    ValidationRecord,
    VerifyOwnership,
)
from ..identity.credentials import utcnow

__all__ = [
    "Actor",
    "AddRequest",
    "AppResolver",
    "AppServing",
    "ClaimView",
    "DNSProvider",
    "DomainService",
    "DomainView",
    "HostingStatus",
    "HostnameView",
    "Manager",
    "Role",
    "Summary",
    "TargetView",
]

class DNSProvider(StrEnum):
    CLOUDFLARE = "cloudflare"
    OTHER = "other"
    UNSURE = "unsure"


class Role(StrEnum):
    PRIMARY = "primary"
    REDIRECT = "redirect"


class Summary(StrEnum):
    VERIFY_OWNERSHIP = "verify_ownership"
    OWNERSHIP_VERIFIED = "ownership_verified"
    PREPARING_HTTPS = "preparing_https"
    READY_TO_CONNECT = "ready_to_connect"
    WAITING_FOR_DNS = "waiting_for_dns"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    NEEDS_ATTENTION = "needs_attention"
    DISCONNECTING = "disconnecting"


@dataclass(frozen=True, slots=True)
class HostingStatus:
    """Workspace permission and installation readiness for custom domains."""

    workspace_allowed: bool = True
    installation_available: bool = False

    @property
    def available(self) -> bool:
        return self.workspace_allowed and self.installation_available


@dataclass(frozen=True, slots=True)
class Actor:
    """A signed-in person and workspace for one domain action."""

    workspace_id: int
    user_id: int
    session_id_hash: str = ""


@dataclass(frozen=True, slots=True)
class AppServing:
    """The narrow serving decision the domain service needs."""

    app_id: str = ""
    name: str = ""
    public: bool = False
    available: bool = False
    exists: bool = True


class AppResolver(Protocol):
    """Report authoritative app availability for eligibility and activation."""

    def resolve_serving(self, app_id: str) -> AppServing: ...


class Manager(Protocol):
    """Transport-neutral custom-domain surface for dashboard, API and MCP."""

    def add(self, actor: Actor, request: AddRequest) -> DomainView: ...

    def list(self, actor: Actor) -> list[DomainView]: ...

    def get(self, actor: Actor, domain_id: str) -> DomainView: ...

    def set_dns_provider(
        self,
        actor: Actor,
        domain_id: str,
        revision: int,
        provider: DNSProvider,
    ) -> DomainView: ...

    def verify_ownership(
        self, actor: Actor, domain_id: str, revision: int
    ) -> DomainView: ...

    def prepare(
        self, actor: Actor, domain_id: str, revision: int, app_id: str
    ) -> DomainView: ...

    def connect(
        self, actor: Actor, domain_id: str, revision: int
    ) -> DomainView: ...

    def disconnect(
        self, actor: Actor, domain_id: str, revision: int
    ) -> DomainView: ...

    def remove(
        self, actor: Actor, domain_id: str, revision: int
    ) -> DomainView: ...

    def check(self, actor: Actor, domain_id: str) -> DomainView: ...

    def initialize(self) -> None: ...

    def probe(self, hostname: str, nonce: str) -> RouteProof: ...

    def reconcile(self) -> None: ...


@dataclass(frozen=True, slots=True)
class AddRequest:
    hostname: str
    www: bool = False
    dns_provider: DNSProvider = DNSProvider.UNSURE
    request_id: str = ""
    app_id: str = ""
    setup: DNSInspection | None = None


@dataclass(frozen=True, slots=True)
class ClaimView:
    name: str = ""
    value: str = ""
    expires_at: datetime | None = None
    verified: bool = False
    verified_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class TargetView:
    app_id: str
    name: str = ""
    public: bool = False
    available: bool = False
    creator_id: int = 0
    exists: bool = True


@dataclass(slots=True)
class HostnameView:
    hostname: str
    role: Role
    is_root: bool
    summary: Summary
    verified: bool
    verified_at: datetime | None
    serving: bool
    https: PublicState
    routing: DNSInstruction | None = None
    routing_error: Code | None = None
    last_checked_at: datetime | None = None


@dataclass(slots=True)
class DomainView:
    id: str
    revision: int
    dns_provider: DNSProvider
    claim: ClaimView
    hostnames: list[HostnameView] = field(default_factory=list)
    target: TargetView | None = None
    provisioning_available: bool = False
    connection_requested: bool = False
    removing: bool = False
    can_set_dns_provider: bool = False
    can_verify: bool = False
    can_prepare: bool = False
    can_connect: bool = False
    can_disconnect: bool = False
    can_remove: bool = False
    setup: DNSInspection | None = None
    setup_checked_at: datetime | None = None
    setup_expired: bool = False
    hostname_claimed: bool = False
    workspace_allowed: bool = True
    paused: bool = False


class DomainService:
    """Own custom-domain orchestration and its public projection."""

    def __init__(
        self,
        store: DomainStore,
        apps: AppResolver,
        *,
        provider: Provider | None = None,
        dns: DNSResolver | None = None,
        route_verifier: RouteVerifier | None = None,
        routing_target: str = "",
        reserved_hosts: Sequence[str] = (),
        workspace_limit: int = 0,
        installation_limit: int = 0,
        now: Callable[[], datetime] = utcnow,
        random_bytes: Callable[[int], bytes] | None = None,
        lease_owner: str = "",
        wake: Callable[[], None] | None = None,
        setup_dns: SetupDNS | None = None,
        notify_ready: Callable[[str, str], None] | None = None,
    ) -> None:
        if workspace_limit < 0 or installation_limit < 0:
            raise problem(
                Code.REQUEST_INVALID,
                ValueError("custom domain limits must be positive"),
            )
        reserved = list(reserved_hosts)
        target = ""
        if routing_target:
            target = normalize_hostname(routing_target)
            reserved.append(target)
        self.store = store
        self.apps = apps
        self.provider = provider
        self.dns = dns
        self.route = route_verifier
        self.policy = HostnamePolicy(reserved)
        self.routing_target = target
        self.workspace_limit = workspace_limit or DEFAULT_CUSTOM_DOMAIN_LIMIT
        self.installation_limit = installation_limit or 100
        self._now = now
        self._random_bytes = random_bytes or secrets.token_bytes
        self.owner = lease_owner or _process_owner()
        self.initialized = False
        self._wake = wake
        self._setup_dns = setup_dns
        self._notify_ready = notify_ready

    # -- public operations --------------------------------------------

    @property
    def provisioning_available(self) -> bool:
        return self.provider is not None and bool(self.routing_target)

    def workspace_allowed(self, workspace_id: int) -> bool:
        """Return the saved workspace permission for custom domains."""
        return self.store.domains_allowed(workspace_id)

    def hosting_status(self, workspace_id: int) -> HostingStatus:
        """Return permission and installation readiness for the UI."""
        return HostingStatus(
            workspace_allowed=self.workspace_allowed(workspace_id),
            installation_available=self.provisioning_available,
        )

    def initialize(self) -> None:
        """Clear restored runtime evidence and enable reconciliation."""
        if self.initialized:
            return
        self.store.invalidate_runtime_evidence(self._now())
        self.initialized = True

    def add(self, actor: Actor, request: AddRequest) -> DomainView:
        self._require_actor(actor)
        self._require_workspace_allowed(actor.workspace_id)
        host = self.policy.normalize(request.hostname)
        if request.setup is not None and request.setup.needs_subdomain:
            raise problem(Code.HOSTNAME_UNSUPPORTED)
        if request.www:
            if not is_root_hostname(host):
                raise problem(
                    Code.HOSTNAME_UNSUPPORTED,
                    ValueError("www redirect requires a root domain"),
                )
            self.policy.normalize(www_hostname(host))
        provider = _dns_provider(request.dns_provider)
        claim = new_ownership_claim(self._random_bytes(32))
        now = self._now()
        try:
            group = self.store.create_draft(
                _create_draft(
                    actor,
                    host,
                    request,
                    provider,
                    claim,
                    self.workspace_limit,
                    self.installation_limit,
                    now,
                )
            )
        except StoreError as exc:
            raise store_error(exc) from exc
        if request.setup is not None and self._wake is not None:
            self._wake()
        return self._view(group, actor)

    def app_setup(self, actor: Actor, app_id: str) -> DomainView | None:
        self._require_actor(actor)
        app = self.store.app_meta(app_id)
        if app is None or not app.exists or app.workspace_id != actor.workspace_id:
            raise problem(Code.DOMAIN_NOT_FOUND)
        if app.creator_id != actor.user_id:
            raise problem(Code.DOMAIN_FORBIDDEN)
        group = self.store.app_group(actor.workspace_id, app_id, self._now())
        return self._view(group, actor) if group is not None else None

    def inspect_address(self, hostname: str) -> DNSInspection:
        """Return DNS guidance for a normalized, non-reserved hostname."""
        return inspect_dns(self.policy.normalize(hostname), self._setup_dns)

    def list(self, actor: Actor) -> list[DomainView]:
        self._require_actor(actor)
        try:
            groups = self.store.list_groups(actor.workspace_id)
        except StoreError as exc:
            raise store_error(exc) from exc
        return [self._view(group, actor) for group in groups]

    def get(self, actor: Actor, domain_id: str) -> DomainView:
        self._require_actor(actor)
        try:
            group = self.store.group(actor.workspace_id, domain_id)
        except StoreError as exc:
            raise store_error(exc) from exc
        return self._view(group, actor)

    def set_dns_provider(
        self,
        actor: Actor,
        domain_id: str,
        revision: int,
        provider: DNSProvider | str,
    ) -> DomainView:
        self._require_actor(actor)
        if provider not in SETUP_PROVIDERS:
            raise problem(
                Code.REQUEST_INVALID, ValueError("unknown dns provider")
            )
        try:
            group = self.store.set_dns_provider(
                SetDNSProvider(
                    workspace_id=actor.workspace_id,
                    group_id=domain_id,
                    actor_id=actor.user_id,
                    session_id_hash=actor.session_id_hash,
                    expected_revision=revision,
                    dns_provider=str(provider),
                    now=self._now(),
                )
            )
        except StoreError as exc:
            raise store_error(exc) from exc
        return self._view(group, actor)

    def verify_ownership(
        self, actor: Actor, domain_id: str, revision: int
    ) -> DomainView:
        self._require_actor(actor)
        try:
            group = self.store.group(actor.workspace_id, domain_id)
        except StoreError as exc:
            raise store_error(exc) from exc
        if group.removed:
            raise problem(Code.DOMAIN_CONFLICT)
        if group.verified:
            return self._view(group, actor)
        verified = self._verify_group(group, revision, actor)
        return self._view(verified, actor)

    def _verify_group(self, group: Group, revision: int, actor: Actor) -> Group:
        now = self._now()
        if not _after(group.draft_expires_at, now):
            raise problem(Code.CLAIM_EXPIRED)
        proof_host = _ownership_hostname(group)
        if not proof_host:
            raise problem(Code.CLAIM_MISSING)
        self._require_workspace_allowed(group.workspace_id)
        policy_revision = self.store.policy_revision(group.workspace_id)
        if group.setup is not None:
            if group.actor_id != actor.user_id:
                raise problem(Code.DOMAIN_FORBIDDEN)
            if not self.store.begin_ownership_check(group, now, manual=bool(actor.session_id_hash)):
                raise temporary_problem(Code.DOMAIN_BUSY)
        self._verify_proof(
            proof_host,
            OwnershipClaim(
                value=group.claim_value,
                expires_at=_parse(group.draft_expires_at),
            ),
        )
        try:
            can_connect = False
            if (
                group.setup is not None and group.app_id
                and not group.setup.needs_subdomain and self.provisioning_available
            ):
                target, _, _, _ = self._load_app(group.app_id)
                can_connect = target.available
            verified = self.store.verify_ownership(
                VerifyOwnership(
                    workspace_id=actor.workspace_id,
                    group_id=group.id,
                    actor_id=actor.user_id,
                    session_id_hash=actor.session_id_hash,
                    expected_revision=revision,
                    claim_value=group.claim_value,
                    observed_at=now,
                    workspace_limit=self.workspace_limit,
                    installation_limit=self.installation_limit,
                    now=self._now(),
                    prepare_app=self.provisioning_available,
                    connect_app=can_connect,
                    policy_revision=policy_revision,
                )
            )
        except StoreError as exc:
            raise store_error(exc) from exc
        if group.setup is not None and self._wake is not None:
            self._wake()
        return verified

    def prepare(
        self, actor: Actor, domain_id: str, revision: int, app_id: str
    ) -> DomainView:
        self._require_actor(actor)
        self._require_workspace_allowed(actor.workspace_id)
        self._require_provisioning()
        try:
            current = self.store.group(actor.workspace_id, domain_id)
        except StoreError as exc:
            raise store_error(exc) from exc
        if current.revision != revision:
            raise problem(Code.DOMAIN_STALE)
        if current.intent != INTENT_NONE:
            raise problem(Code.DOMAIN_CONFLICT)
        try:
            group = self.store.select_app(
                SelectApp(
                    workspace_id=actor.workspace_id,
                    group_id=domain_id,
                    actor_id=actor.user_id,
                    session_id_hash=actor.session_id_hash,
                    app_id=app_id,
                    expected_revision=revision,
                    now=self._now(),
                )
            )
        except StoreError as exc:
            raise store_error(exc) from exc
        if self._wake is not None:
            self._wake()
        return self._view(group, actor)

    def connect(
        self, actor: Actor, domain_id: str, revision: int
    ) -> DomainView:
        self._require_actor(actor)
        self._require_workspace_allowed(actor.workspace_id)
        self._require_provisioning()
        try:
            group = self.store.group(actor.workspace_id, domain_id)
        except StoreError as exc:
            raise store_error(exc) from exc
        if group.app_id:
            app, _, workspace_id, ok = self._load_app(group.app_id)
            if not ok or workspace_id != actor.workspace_id or not app.available:
                raise problem(Code.APP_UNAVAILABLE)
        if group.setup is not None and group.setup.needs_subdomain:
            raise problem(Code.HOSTNAME_UNSUPPORTED)
        if (
            group.setup is not None and group.setup.routing_state != "empty"
            and not all(host.provider_ssl_status == "active" for host in group.hostnames)
        ):
            raise problem(Code.HTTPS_REQUIRED)
        try:
            connected = self.store.request_connection(
                _connect(actor, domain_id, revision, self._now())
            )
        except StoreError as exc:
            raise store_error(exc) from exc
        if self._wake is not None:
            self._wake()
        return self._view(connected, actor)

    def disconnect(
        self, actor: Actor, domain_id: str, revision: int
    ) -> DomainView:
        self._require_actor(actor)
        try:
            group = self.store.disconnect(
                _disconnect(actor, domain_id, revision, self._now())
            )
        except StoreError as exc:
            raise store_error(exc) from exc
        return self._view(group, actor)

    def remove(
        self, actor: Actor, domain_id: str, revision: int
    ) -> DomainView:
        self._require_actor(actor)
        try:
            group = self.store.remove(
                RemoveDomain(
                    workspace_id=actor.workspace_id,
                    group_id=domain_id,
                    actor_id=actor.user_id,
                    session_id_hash=actor.session_id_hash,
                    expected_revision=revision,
                    now=self._now(),
                )
            )
        except StoreError as exc:
            raise store_error(exc) from exc
        if self._wake is not None:
            self._wake()
        return self._view(group, actor)

    def check(self, actor: Actor, domain_id: str) -> DomainView:
        self._require_actor(actor)
        if not self.initialized:
            raise problem(
                Code.EVIDENCE_UNAVAILABLE,
                ValueError("domain service is not initialized"),
            )
        if self.provider is None:
            raise problem(Code.PROVIDER_UNAVAILABLE)
        try:
            group = self.store.group(actor.workspace_id, domain_id)
        except StoreError as exc:
            raise store_error(exc) from exc
        if not self._can_check(actor, group):
            raise problem(Code.DOMAIN_FORBIDDEN)
        if group.verified and not group.removed:
            for domain in group.hostnames:
                try:
                    self._reconcile_domain(group, domain)
                except Problem as exc:
                    if temporary(exc) or is_code(exc, Code.DOMAIN_BUSY):
                        continue
                    raise
        try:
            refreshed = self.store.group(actor.workspace_id, domain_id)
        except StoreError as exc:
            raise store_error(exc) from exc
        return self._view(refreshed, actor)

    def probe(self, hostname: str, nonce: str) -> RouteProof:
        if not self.initialized:
            raise problem(
                Code.EVIDENCE_UNAVAILABLE,
                ValueError("domain service is not initialized"),
            )
        host = normalize_hostname(hostname)
        now = self._now()
        binding = self.store.binding_by_hostname(host, now)
        if binding is None:
            raise problem(Code.DOMAIN_NOT_FOUND)
        try:
            self.store.validate_probe(
                host, binding.generation, nonce, now
            )
        except StoreError as exc:
            raise store_error(exc) from exc
        return proof_for(host, binding.app_id, binding.generation, nonce)

    def reconcile(self, cancelled: Callable[[], bool] | None = None) -> None:
        """Process currently due registrations and cleanups."""
        if not self.initialized:
            raise problem(
                Code.EVIDENCE_UNAVAILABLE,
                ValueError("domain service is not initialized"),
            )
        now = self._now()
        first: Problem | None = None
        for group in self.store.due_ownership_checks(now):
            if cancelled is not None and cancelled():
                return
            try:
                self._verify_group(group, group.revision, Actor(group.workspace_id, group.actor_id))
            except Problem as exc:
                if exc.code == Code.INTERNAL and first is None:
                    first = exc
            except StoreError:
                continue
        if self.provider is None:
            if first is not None:
                raise first
            return
        try:
            due = self.store.due_domains(self._now(), 50)
        except StoreError as exc:
            first = store_error(exc)
            due = []
        for domain in due:
            if cancelled is not None and cancelled():
                return
            try:
                group = self.store.group(domain.workspace_id, domain.group_id)
            except StoreError as exc:
                if first is None:
                    first = store_error(exc)
                continue
            if group.removed:
                continue
            try:
                self._reconcile_domain(group, domain)
            except Problem as exc:
                if first is None:
                    first = exc
        try:
            cleanups = self.store.pending_cleanups(now, 20)
        except StoreError as exc:
            if first is None:
                first = store_error(exc)
            cleanups = []
        for cleanup in cleanups:
            if cancelled is not None and cancelled():
                return
            try:
                self._reconcile_cleanup(cleanup)
            except Problem as exc:
                if first is None:
                    first = exc
        if self._notify_ready is not None:
            for domain_id, group_id, workspace_id in self.store.ready_mail_candidates(self._now()):
                if cancelled is not None and cancelled():
                    return
                try:
                    group = self.store.group(workspace_id, group_id)
                    if not group.app_id or not self._load_app(group.app_id)[0].available:
                        continue
                    recipient = self.store.claim_ready_mail(domain_id, group, self._now())
                except StoreError as exc:
                    if first is None:
                        first = store_error(exc)
                    continue
                if recipient:
                    self._notify_ready(recipient, _ownership_hostname(group))
        if first is not None:
            raise first

    # -- orchestration helpers ----------------------------------------

    def _verify_proof(
        self, hostname: str, claim: OwnershipClaim
    ) -> None:
        if self.dns is None:
            raise temporary_problem(Code.DNS_UNAVAILABLE)
        OwnershipVerifier(self.dns, self._now).verify(hostname, claim)

    def _reconcile_domain(
        self, group: Group, domain: Domain
    ) -> None:
        now = self._now()
        if not _host_connected(group, domain) and not self.store.domains_allowed(
            group.workspace_id
        ):
            return
        try:
            lease = self.store.acquire_lease(
                AcquireLease(
                    domain_id=domain.id,
                    owner=self.owner,
                    expected_generation=group.generation,
                    ttl=timedelta(minutes=2),
                    now=now,
                )
            )
        except PolicyDisabled:
            return
        except (LeaseHeld, Stale) as exc:
            raise problem(Code.DOMAIN_BUSY, exc) from exc
        except StoreError as exc:
            raise store_error(exc) from exc
        try:
            expiry = (
                None if group.verified else _parse(group.draft_expires_at)
            )
            proof_host = _ownership_hostname(group)
            if not proof_host:
                self._clear_serving(domain, lease)
                self._record_failure(
                    domain, lease, "ownership_lost", now + timedelta(minutes=30)
                )
                return
            try:
                self._verify_proof(
                    proof_host,
                    OwnershipClaim(value=group.claim_value, expires_at=expiry),
                )
            except Problem as exc:
                if temporary(exc):
                    self._record_failure(
                        domain,
                        lease,
                        "dns_unavailable",
                        now + timedelta(minutes=5),
                    )
                    return
                self._clear_serving(domain, lease)
                self._record_failure(
                    domain, lease, "ownership_lost", now + timedelta(minutes=30)
                )
                return
            if self.provider is None:
                self._record_failure(
                    domain,
                    lease,
                    "provider_unavailable",
                    now + timedelta(minutes=30),
                )
                return
            try:
                registration = self._provider_registration(
                    group, domain, lease, now
                )
            except Problem as exc:
                if is_code(exc, Code.HOSTING_DISABLED):
                    return
                self._record_provider_failure(domain, lease, exc, now)
                return
            except BaseException:  # noqa: BLE001 - fail closed
                self._record_failure(
                    domain,
                    lease,
                    "provider_unavailable",
                    now + timedelta(minutes=5),
                )
                return
            code = _safe_provider_code(registration)
            next_at = now + (
                timedelta(hours=1)
                if registration.active
                else timedelta(minutes=10)
            )
            try:
                self.store.record_observation(
                    Observation(
                        lease=lease,
                        status=registration.status,
                        ssl_status=registration.ssl_status,
                        error_code=code,
                        validation=_store_validation(
                            registration, domain.validation
                        ),
                        next_attempt_at=next_at,
                        observed_at=now,
                    )
                )
            except Stale as exc:
                raise problem(Code.DOMAIN_STALE, exc) from exc
            except StoreError as exc:
                raise store_error(exc) from exc
            if group.intent != INTENT_CONNECT or not group.app_id:
                return
            if group.setup is not None and not registration.active:
                if domain.serving_evidence_at:
                    self._clear_serving(domain, lease)
                return
            try:
                expectation = self.store.probe_expectation(
                    lease, domain.hostname, now
                )
            except (NotFound, Stale, PolicyDisabled):
                return
            except StoreError as exc:
                raise store_error(exc) from exc
            if self.route is None:
                self._record_observed_failure(
                    lease,
                    registration,
                    domain.validation,
                    "route_unavailable",
                    now + timedelta(minutes=5),
                )
                return
            try:
                evidence = self.route.verify(
                    RouteExpectation(
                        hostname=expectation.hostname,
                        app_id=expectation.app_id,
                        binding_generation=expectation.binding_generation,
                        nonce=expectation.nonce,
                        expires_at=expectation.expires_at,
                    )
                )
            except Problem as exc:
                if temporary(exc):
                    self._record_observed_failure(
                        lease,
                        registration,
                        domain.validation,
                        "route_unavailable",
                        now + timedelta(minutes=5),
                    )
                    return
                self._clear_serving(domain, lease)
                code = (
                    "route_mismatch"
                    if is_code(exc, Code.ROUTE_MISMATCH)
                    or is_code(exc, Code.ROUTE_REDIRECTED)
                    or is_code(exc, Code.ROUTE_UNSAFE_ADDRESS)
                    else "route_missing"
                )
                self._record_observed_failure(
                    lease,
                    registration,
                    domain.validation,
                    code,
                    now + timedelta(minutes=5),
                )
                return
            try:
                self.store.record_serving_evidence(
                    ServingEvidence(
                        lease=lease, observed_at=evidence.observed_at
                    )
                )
            except (Stale, Conflict, NotVerified, PolicyDisabled):
                return
            except StoreError as exc:
                raise store_error(exc) from exc
        finally:
            self.store.release_lease(lease, self._now())

    def _provider_registration(
        self, group: Group, domain: Domain, lease, now: datetime
    ) -> Registration:
        assert self.provider is not None
        if domain.provider_hostname_id:
            return self.provider.get(domain.provider_hostname_id)
        if group.intent not in {INTENT_PREPARE, INTENT_CONNECT}:
            raise problem(
                Code.PROVIDER_UNAVAILABLE,
                ValueError("no provider prepare intent"),
            )
        if domain.provider_create_state in {
            CREATE_ATTEMPTED,
            CREATE_AMBIGUOUS,
            CREATE_OWNED,
        }:
            raise problem(
                Code.PROVIDER_AMBIGUOUS,
                ValueError("provider create requires operator recovery"),
            )
        candidates = self.provider.list_by_hostname(domain.hostname, 50)
        if candidates:
            raise problem(
                Code.PROVIDER_CONFLICT,
                ValueError("hostname already exists at provider"),
            )
        try:
            self.store.begin_provider_create(lease, now)
        except PolicyDisabled as exc:
            raise problem(Code.HOSTING_DISABLED, exc) from exc
        except (Conflict, Stale) as exc:
            raise problem(Code.PROVIDER_AMBIGUOUS, exc) from exc
        except StoreError as exc:
            raise store_error(exc) from exc
        try:
            registration = self.provider.create(
                RegistrationRequest(hostname=domain.hostname)
            )
        except BaseException as exc:
            self._mark_ambiguous(lease, now)
            if isinstance(exc, Problem):
                raise
            raise problem(Code.PROVIDER_AMBIGUOUS, exc) from exc
        if not registration.id:
            self._mark_ambiguous(lease, now)
            raise problem(
                Code.PROVIDER_AMBIGUOUS,
                ValueError("provider create returned no id"),
            )
        try:
            self.store.bind_provider_hostname(
                domain.id, lease, registration.id, now
            )
        except Conflict as exc:
            self._mark_ambiguous(lease, now)
            raise problem(Code.PROVIDER_CONFLICT, exc) from exc
        except StoreError as exc:
            self._mark_ambiguous(lease, now)
            raise store_error(exc) from exc
        if registration.incomplete:
            try:
                return self.provider.get(registration.id)
            except BaseException:  # noqa: BLE001 - keep the create response
                return registration
        return registration

    def _mark_ambiguous(self, lease, now: datetime) -> None:
        try:
            self.store.mark_provider_create_ambiguous(lease, now)
        except StoreError:
            pass

    def _record_provider_failure(
        self, domain: Domain, lease, exc: Problem, now: datetime
    ) -> None:
        if is_code(exc, Code.PROVIDER_AMBIGUOUS):
            self._record_failure(
                domain,
                lease,
                "provider_create_ambiguous",
                now + timedelta(hours=2),
            )
        elif is_code(exc, Code.PROVIDER_RATE_LIMITED):
            delay = exc.retry_after or timedelta(minutes=1)
            delay = min(max(delay, timedelta(minutes=1)), timedelta(hours=6))
            self._record_failure(
                domain,
                lease,
                "provider_rate_limited",
                now + delay,
            )
        elif temporary(exc):
            self._record_failure(
                domain, lease, "provider_unavailable", now + timedelta(minutes=5)
            )
        elif is_code(exc, Code.PROVIDER_NOT_FOUND):
            self._clear_serving(domain, lease)
            self._record_failure(
                domain, lease, "provider_inactive", now + timedelta(hours=1)
            )
        elif is_code(exc, Code.PROVIDER_CONFLICT):
            self._record_failure(
                domain, lease, "provider_conflict", now + timedelta(hours=2)
            )
        else:
            self._record_failure(
                domain, lease, "provider_rejected", now + timedelta(minutes=30)
            )

    def _reconcile_cleanup(self, cleanup: Cleanup) -> None:
        now = self._now()
        try:
            acquired = self.store.acquire_cleanup(
                AcquireCleanup(
                    group_id=cleanup.group_id,
                    owner=self.owner,
                    ttl=timedelta(minutes=2),
                    now=now,
                )
            )
        except (LeaseHeld, Stale, Conflict):
            return
        except StoreError as exc:
            raise store_error(exc) from exc
        uncertain = False
        has_provider_id = False
        for host in acquired.hostnames:
            if host.provider_hostname_id:
                has_provider_id = True
            if (
                not host.provider_hostname_id
                and host.provider_create_state
                and host.provider_create_state != CREATE_NONE
            ):
                uncertain = True
        if uncertain:
            self._finish_cleanup(
                acquired,
                False,
                "provider_create_ambiguous",
                now + timedelta(hours=2),
            )
            return
        if self.provider is None:
            if has_provider_id:
                self._finish_cleanup(
                    acquired,
                    False,
                    "provider_unavailable",
                    now + timedelta(hours=1),
                )
            else:
                self._finish_cleanup(acquired, True, "", None)
            return
        for host in acquired.hostnames:
            if not host.provider_hostname_id:
                continue
            try:
                self.provider.delete(host.provider_hostname_id)
            except Problem as exc:
                code = "provider_unavailable"
                next_at = now + timedelta(minutes=30)
                if is_code(exc, Code.PROVIDER_RATE_LIMITED):
                    delay = exc.retry_after or timedelta(minutes=1)
                    next_at = now + max(delay, timedelta(minutes=1))
                    code = "provider_rate_limited"
                self._finish_cleanup(acquired, False, code, next_at)
                return
            except BaseException:  # noqa: BLE001 - fail closed
                self._finish_cleanup(
                    acquired,
                    False,
                    "provider_unavailable",
                    now + timedelta(minutes=30),
                )
                return
            try:
                self.store.clear_provider_hostname(
                    host.id, acquired, now
                )
            except (Stale, NotFound):
                return
            except StoreError as exc:
                raise store_error(exc) from exc
        self._finish_cleanup(acquired, True, "", None)

    def _finish_cleanup(
        self,
        cleanup: Cleanup,
        success: bool,
        code: str,
        next_at: datetime | None,
    ) -> None:
        try:
            self.store.finish_cleanup(
                cleanup, success, code, next_at, self._now()
            )
        except (Stale, NotFound):
            return
        except StoreError as exc:
            raise store_error(exc) from exc

    def _record_failure(
        self, domain: Domain, lease, code: str, next_at: datetime
    ) -> None:
        self._record_observation(
            lease,
            domain.provider_status,
            domain.provider_ssl_status,
            code,
            domain.validation,
            next_at,
        )

    def _record_observed_failure(
        self,
        lease,
        registration: Registration,
        previous: Sequence[ValidationRecord],
        code: str,
        next_at: datetime,
    ) -> None:
        self._record_observation(
            lease,
            registration.status,
            registration.ssl_status,
            code,
            _store_validation(registration, previous),
            next_at,
        )

    def _record_observation(
        self,
        lease,
        status: str,
        ssl_status: str,
        code: str,
        validation: Sequence[ValidationRecord],
        next_at: datetime,
    ) -> None:
        try:
            self.store.record_observation(
                Observation(
                    lease=lease,
                    status=status,
                    ssl_status=ssl_status,
                    error_code=code or "provider_unavailable",
                    validation=validation,
                    next_attempt_at=next_at,
                    observed_at=self._now(),
                )
            )
        except StoreError:
            pass

    def _clear_serving(self, domain: Domain, lease) -> None:
        try:
            self.store.clear_serving_evidence(domain.id, lease, self._now())
        except StoreError:
            pass

    # -- projection ----------------------------------------------------

    def _view(self, group: Group, actor: Actor) -> DomainView:
        now = self._now()
        dns_provider = _stored_dns_provider(group.dns_provider)
        allowed = self.store.domains_allowed(group.workspace_id)
        view = DomainView(
            id=group.id,
            revision=group.revision,
            dns_provider=dns_provider,
            claim=ClaimView(),
            workspace_allowed=allowed,
            paused=(
                not allowed
                and not group.removed
                and not _group_connected(group)
            ),
            can_verify=(
                allowed
                and group.actor_id == actor.user_id
                and not group.verified
                and not group.removed
                and (group.setup is None or bool(group.app_id))
            ),
            can_remove=(
                group.actor_id == actor.user_id and not group.removed
            ),
            provisioning_available=self.provisioning_available,
            connection_requested=(
                group.intent == INTENT_CONNECT and not group.removed
            ),
            removing=group.removed,
            can_set_dns_provider=self._can_set_dns_provider(group, actor),
            setup=group.setup,
            setup_checked_at=_parse(group.setup_checked_at),
            setup_expired=group.setup is not None and not group.verified
            and not _after(group.draft_expires_at, now),
            hostname_claimed=group.setup is not None and not group.verified
            and self.store.hostname_claimed(group.setup.hostname, group.id),
        )
        primary = group.hostname(ROLE_PRIMARY)
        if primary is not None:
            view.claim = ClaimView(
                name=claim_record_name(primary.hostname),
                value=group.claim_value,
                expires_at=_parse(group.draft_expires_at),
                verified=group.verified,
                verified_at=_parse(group.verified_at),
            )
        target: TargetView | None = None
        if group.app_id:
            app, creator_id, workspace_id, ok = self._load_app(group.app_id)
            if ok:
                target = TargetView(
                    app_id=group.app_id,
                    name=app.name if app.exists else "",
                    public=app.public if app.exists else False,
                    available=app.available if app.exists else False,
                    creator_id=(
                        creator_id
                        if workspace_id == group.workspace_id
                        else 0
                    ),
                    exists=app.exists,
                )
            else:
                target = TargetView(app_id=group.app_id, exists=False)
            view.target = target
        view.can_prepare = (
            allowed
            and view.provisioning_available
            and group.verified
            and not group.removed
            and group.intent == INTENT_NONE
            and (group.setup is None or group.actor_id == actor.user_id)
            and self.store.actor_created_app(group.workspace_id, actor.user_id)
        )
        creator = target is not None and target.creator_id == actor.user_id
        view.can_connect = (
            allowed
            and view.provisioning_available
            and group.verified
            and not group.removed
            and bool(group.app_id)
            and creator
            and group.intent != INTENT_CONNECT
            and target is not None
            and target.available
            and (group.setup is None or (
                group.intent == INTENT_PREPARE and not group.setup.needs_subdomain
            ))
            and (
                group.setup is None or group.setup.routing_state == "empty"
                or all(host.provider_ssl_status == "active" for host in group.hostnames)
            )
        )
        view.can_disconnect = (
            not group.removed
            and group.intent == INTENT_CONNECT
            and (group.actor_id == actor.user_id or creator)
        )
        for domain in group.hostnames:
            public = self._public_state(domain, dns_provider)
            connected = self._connected(group, domain, target, now)
            host = HostnameView(
                hostname=domain.hostname,
                role=_store_role(domain.role),
                is_root=is_root_hostname(domain.hostname),
                summary=self._summary(
                    group, domain, public, target, now, connected
                ),
                verified=domain.verified,
                verified_at=_parse(domain.verified_at),
                serving=connected,
                https=public,
                routing_error=_routing_error(domain.reconcile_error_code),
                last_checked_at=_parse(domain.provider_observed_at),
            )
            if (
                view.provisioning_available
                and view.connection_requested
                and group.verified
                and group.app_id
            ):
                host.routing = routing_instruction(
                    domain.hostname, self.routing_target
                )
            view.hostnames.append(host)
        if group.actor_id != actor.user_id:
            view.claim = ClaimView(verified=group.verified)
            for host in view.hostnames:
                host.https.instructions = []
                host.routing = None
        if view.hostname_claimed or view.setup_expired:
            view.can_verify = False
        return view

    def _public_state(
        self, domain: Domain, dns_provider: DNSProvider
    ) -> PublicState:
        state = PublicState(
            hostname_active=domain.provider_status == "active",
            certificate_active=domain.provider_ssl_status == "active",
        )
        if (
            domain.provider_status == "active"
            and domain.provider_ssl_status == "active"
        ):
            state.phase = PublicPhase.READY
            return state
        for record in domain.validation:
            try:
                purpose = InstructionPurpose(record.purpose)
            except ValueError:
                purpose = InstructionPurpose.CERTIFICATE_VALIDATION
            if purpose not in {
                InstructionPurpose.HOSTNAME_VALIDATION,
                InstructionPurpose.CERTIFICATE_VALIDATION,
            }:
                purpose = InstructionPurpose.CERTIFICATE_VALIDATION
            if (
                purpose == InstructionPurpose.HOSTNAME_VALIDATION
                and dns_provider == DNSProvider.CLOUDFLARE
            ):
                continue
            if (
                purpose == InstructionPurpose.CERTIFICATE_VALIDATION
                and state.certificate_active
            ) or (
                purpose == InstructionPurpose.HOSTNAME_VALIDATION
                and state.hostname_active
            ):
                continue
            record_type = record.type or "TXT"
            state.instructions.append(
                DNSInstruction(
                    purpose=purpose,
                    type=record_type.upper(),
                    name=relative_dns_name(record.name),
                    full_name=record.name,
                    value=record.value,
                )
            )
        if domain.provider_error_code:
            reason, is_temporary = _public_reason(domain.provider_error_code)
            if reason is not PublicReason.NONE:
                state.reason = reason
                state.phase = (
                    PublicPhase.PREPARING
                    if is_temporary
                    else PublicPhase.NEEDS_ATTENTION
                )
                return state
        if attention_status(domain.provider_status) or attention_ssl_status(
            domain.provider_ssl_status
        ):
            state.phase = PublicPhase.NEEDS_ATTENTION
            state.reason = PublicReason.PROVIDER_INACTIVE
            return state
        if state.instructions:
            state.phase = PublicPhase.PENDING_DNS
            state.reason = PublicReason.AWAITING_DNS
            return state
        state.phase = PublicPhase.PREPARING
        state.reason = PublicReason.AWAITING_PROVIDER
        return state

    def _summary(
        self,
        group: Group,
        domain: Domain,
        public: PublicState,
        target: TargetView | None,
        now: datetime,
        connected: bool,
    ) -> Summary:
        if group.removed:
            if group.cleanup_error_code:
                return Summary.NEEDS_ATTENTION
            return Summary.DISCONNECTING
        if not group.verified:
            return Summary.VERIFY_OWNERSHIP
        if not group.app_id:
            return Summary.OWNERSHIP_VERIFIED
        if group.intent == INTENT_PREPARE:
            if (
                public.certificate_active
                and public.phase != PublicPhase.NEEDS_ATTENTION
                and public.phase != PublicPhase.UNAVAILABLE
            ):
                return Summary.READY_TO_CONNECT
            if public.phase == PublicPhase.READY:
                return Summary.READY_TO_CONNECT
            if public.phase == PublicPhase.NEEDS_ATTENTION:
                return Summary.NEEDS_ATTENTION
            return Summary.PREPARING_HTTPS
        if group.intent == INTENT_CONNECT:
            if connected:
                return Summary.CONNECTED
            issue = _routing_error(domain.reconcile_error_code)
            if issue is not None and issue != Code.ROUTE_UNAVAILABLE:
                return Summary.NEEDS_ATTENTION
            if (
                public.phase == PublicPhase.NEEDS_ATTENTION
                or target is None
                or not target.available
            ):
                return Summary.NEEDS_ATTENTION
            if public.phase == PublicPhase.READY:
                return Summary.WAITING_FOR_DNS
            return Summary.CONNECTING
        return Summary.OWNERSHIP_VERIFIED

    def _connected(
        self,
        group: Group,
        domain: Domain,
        target: TargetView | None,
        now: datetime,
    ) -> bool:
        if (
            group.intent == INTENT_CONNECT
            and group.app_id
            and group.verified
            and not group.removed
        ):
            evidence = _parse(domain.serving_evidence_at)
            return (
                target is not None
                and target.exists
                and evidence is not None
                and evidence <= now
                and evidence + SERVING_EVIDENCE_TTL > now
                and domain.serving_evidence_generation == group.generation
            )
        return self._serving(group, domain, target, now)

    def _serving(
        self,
        group: Group,
        domain: Domain,
        target: TargetView | None,
        now: datetime,
    ) -> bool:
        if (
            group.removed
            or not group.verified
            or group.intent != INTENT_CONNECT
            or not group.app_id
            or target is None
        ):
            return False
        evidence = _parse(domain.serving_evidence_at)
        if (
            evidence is None
            or domain.serving_evidence_generation != group.generation
        ):
            return False
        return evidence + SERVING_EVIDENCE_TTL > now

    def _can_check(self, actor: Actor, group: Group) -> bool:
        if group.workspace_id != actor.workspace_id or actor.user_id < 1:
            return False
        if group.actor_id == actor.user_id:
            return True
        if not group.app_id:
            return False
        _, creator_id, workspace_id, ok = self._load_app(group.app_id)
        return (
            ok
            and workspace_id == actor.workspace_id
            and creator_id == actor.user_id
        )

    def _can_set_dns_provider(self, group: Group, actor: Actor) -> bool:
        if (
            group is None
            or group.removed
            or group.workspace_id != actor.workspace_id
            or group.actor_id != actor.user_id
        ):
            return False
        return group.setup is not None or self.store.personal_owner(group.workspace_id, actor.user_id)

    def _load_app(
        self, app_id: str
    ) -> tuple[AppServing, int, int, bool]:
        meta = self.store.app_meta(app_id)
        if meta is None:
            return AppServing(), 0, 0, False
        serving = AppServing(
            app_id=meta.app_id,
            name=meta.name,
            public=meta.public,
            exists=meta.exists,
        )
        try:
            decision = self.apps.resolve_serving(app_id)
        except Exception:  # noqa: BLE001 - availability fails closed
            decision = AppServing()
        decision_app = getattr(decision, "app_id", "")
        serving = replace(
            serving,
            available=bool(getattr(decision, "available", False))
            and (not decision_app or decision_app == app_id),
        )
        return serving, meta.creator_id, meta.workspace_id, True

    def _require_actor(self, actor: Actor) -> None:
        if (
            actor.workspace_id < 1
            or actor.user_id < 1
            or not actor.session_id_hash
        ):
            raise problem(Code.DOMAIN_FORBIDDEN)
        try:
            self.store.actor_member(
                actor.workspace_id,
                actor.user_id,
                actor.session_id_hash,
                self._now(),
            )
        except StoreError as exc:
            raise store_error(exc) from exc

    def _require_workspace_allowed(self, workspace_id: int) -> None:
        if not self.store.domains_allowed(workspace_id):
            raise problem(Code.HOSTING_DISABLED)

    def _require_provisioning(self) -> None:
        if not self.provisioning_available:
            raise problem(Code.PROVIDER_UNAVAILABLE)


# -- mapping helpers ---------------------------------------------------


def _create_draft(
    actor: Actor,
    hostname: str,
    request: AddRequest,
    provider: DNSProvider,
    claim: str,
    workspace_limit: int,
    installation_limit: int,
    now: datetime,
) -> CreateDraft:
    return CreateDraft(
        workspace_id=actor.workspace_id,
        actor_id=actor.user_id,
        session_id_hash=actor.session_id_hash,
        primary_hostname=hostname,
        include_www=request.www,
        dns_provider=provider.value,
        claim_value=claim,
        request_id=request.request_id,
        workspace_limit=workspace_limit,
        installation_limit=installation_limit,
        now=now,
        app_id=request.app_id,
        setup=request.setup,
    )


def _connect(
    actor: Actor, domain_id: str, revision: int, now: datetime
) -> ConnectDomain:
    return ConnectDomain(
        workspace_id=actor.workspace_id,
        group_id=domain_id,
        actor_id=actor.user_id,
        session_id_hash=actor.session_id_hash,
        expected_revision=revision,
        now=now,
    )


def _disconnect(
    actor: Actor, domain_id: str, revision: int, now: datetime
) -> DisconnectDomain:
    return DisconnectDomain(
        workspace_id=actor.workspace_id,
        group_id=domain_id,
        actor_id=actor.user_id,
        session_id_hash=actor.session_id_hash,
        expected_revision=revision,
        now=now,
    )


def _dns_provider(value: DNSProvider | str) -> DNSProvider:
    if value in ("", None):
        return DNSProvider.UNSURE
    try:
        return DNSProvider(value)
    except ValueError as exc:
        raise problem(Code.REQUEST_INVALID, exc) from exc


def _stored_dns_provider(value: str) -> DNSProvider:
    if value == DNS_PROVIDER_CLOUDFLARE:
        return DNSProvider.CLOUDFLARE
    if value == DNS_PROVIDER_OTHER:
        return DNSProvider.OTHER
    return DNSProvider.UNSURE


def _store_role(value: str) -> Role:
    return Role.REDIRECT if value == ROLE_WWW else Role.PRIMARY


def _host_connected(group: Group, domain: Domain) -> bool:
    """Report whether serving evidence has durably activated this hostname."""
    return (
        group.intent == INTENT_CONNECT
        and group.verified
        and not group.removed
        and group.generation > 0
        and domain.verified
        and domain.connected_generation == group.generation
    )


def _group_connected(group: Group) -> bool:
    """Report whether any hostname in the registration was activated."""
    return any(_host_connected(group, domain) for domain in group.hostnames)


def _ownership_hostname(group: Group) -> str:
    primary = group.hostname(ROLE_PRIMARY)
    if primary is not None:
        return primary.hostname
    return group.hostnames[0].hostname if group.hostnames else ""


def _store_validation(
    registration: Registration, previous: Sequence[ValidationRecord]
) -> list[ValidationRecord]:
    state = map_registration(registration)
    if not state.instructions:
        if not registration.active and previous:
            return list(previous)
        return []
    out: list[ValidationRecord] = []
    for instruction in state.instructions:
        record = ValidationRecord(
            purpose=instruction.purpose.value,
            type=instruction.type,
            name=instruction.full_name,
            value=instruction.value,
        )
        if (
            not record.name
            or not record.value
            or len(record.name) > 253
            or len(record.value) > 1024
        ):
            continue
        out.append(record)
    return out


def _safe_provider_code(registration: Registration) -> str:
    if validation_caa(registration.validation_errors):
        return "caa"
    if registration.validation_errors or "timed_out" in registration.ssl_status:
        return "certificate_validation"
    if registration.status in {"blocked", "pending_blocked"}:
        return "provider_blocked"
    if registration.status == "moved":
        return "provider_moved"
    if registration.status in {"deleted", "pending_deletion", "expired"}:
        return "provider_inactive"
    if attention_ssl_status(registration.ssl_status) or attention_status(
        registration.status
    ):
        return "provider_inactive"
    return ""


def _public_reason(code: str) -> tuple[PublicReason, bool]:
    if code in {
        "provider_unavailable",
        "provider_rate_limited",
        "dns_unavailable",
        "route_unavailable",
        "app_unavailable",
    }:
        return PublicReason.PROVIDER_UNAVAILABLE, True
    if code == "caa":
        return PublicReason.CERTIFICATE_AUTHORITY_BLOCKED, False
    if code in {"certificate_validation", "provider_rejected"}:
        return PublicReason.CERTIFICATE_VALIDATION, False
    if code == "provider_blocked":
        return PublicReason.PROVIDER_BLOCKED, False
    if code == "provider_moved":
        return PublicReason.PROVIDER_MOVED, False
    if code in {
        "provider_inactive",
        "provider_conflict",
        "provider_create_ambiguous",
        "ownership_lost",
        "route_missing",
        "route_mismatch",
    }:
        return PublicReason.PROVIDER_INACTIVE, False
    return PublicReason.NONE, False


def _routing_error(code: str) -> Code | None:
    if code == "route_missing":
        return Code.ROUTE_MISSING
    if code == "route_mismatch":
        return Code.ROUTE_MISMATCH
    if code == "route_unavailable":
        return Code.ROUTE_UNAVAILABLE
    return None


def store_error(error: BaseException | None) -> Problem:
    """Map a store failure to its public typed problem."""
    if isinstance(error, Problem):
        return error
    if isinstance(error, NotFound):
        return problem(Code.DOMAIN_NOT_FOUND, error)
    if isinstance(error, Forbidden):
        return problem(Code.DOMAIN_FORBIDDEN, error)
    if isinstance(error, HostnameTaken):
        code = Code.HOSTNAME_IN_WORKSPACE if error.same_workspace else Code.HOSTNAME_TAKEN
        return problem(code, error)
    if isinstance(error, Conflict):
        return problem(Code.DOMAIN_CONFLICT, error)
    if isinstance(error, LimitReached):
        return problem(Code.DOMAIN_LIMIT_REACHED, error)
    if isinstance(error, PolicyDisabled):
        return problem(Code.HOSTING_DISABLED, error)
    if isinstance(error, Stale):
        return problem(Code.DOMAIN_STALE, error)
    if isinstance(error, DraftExpired):
        return problem(Code.CLAIM_EXPIRED, error)
    if isinstance(error, LeaseHeld):
        return problem(Code.DOMAIN_BUSY, error)
    if isinstance(error, NotVerified):
        return problem(Code.DOMAIN_NOT_VERIFIED, error)
    if isinstance(error, (ValueError, TypeError)):
        return problem(Code.REQUEST_INVALID, error)
    return temporary_problem(Code.INTERNAL, error)


def _process_owner() -> str:
    import os

    return f"domains-{os.getpid()}-{secrets.token_hex(8)}"


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def _after(value: str | None, now: datetime) -> bool:
    parsed = _parse(value)
    return parsed is not None and parsed > now
