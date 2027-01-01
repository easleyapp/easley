"""Transactional custom-domain state on SQLite through SQLAlchemy.

Every write takes the ``BEGIN IMMEDIATE`` writer lock through
:class:`~easley_core.store.database.Database` before it reads the rows that
decide the write. Authority, revisions, limits and replay receipts are
rechecked inside that transaction.

Provider and DNS calls never run inside these transactions. The service layer
persists a lease and generation, performs the external call, then records the
observation under the same lease.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..audit import record_history
from ..identity.credentials import is_active, stamp
from ..membership import is_removed
from ..store.database import Database
from ..workspace_policy import domains_allowed
from ..store.models import (
    App,
    CustomDomain,
    CustomDomainAddReceipt,
    CustomDomainAppSetup,
    CustomDomainConnection,
    CustomDomainGroup,
    CustomDomainHandoffCode,
    CustomDomainProbe,
    CustomDomainSession,
    HandoffCode,
    Session as SessionRow,
    User,
    Workspace,
    WorkspacePolicy,
)
from .setup import DNSInspection, SETUP_PROVIDERS

__all__ = [
    "CLEANUP_COMPLETE",
    "CLEANUP_NONE",
    "CLEANUP_PENDING",
    "CREATE_AMBIGUOUS",
    "CREATE_ATTEMPTED",
    "CREATE_NONE",
    "CREATE_OWNED",
    "DEFAULT_CUSTOM_DOMAIN_LIMIT",
    "DNS_PROVIDER_CLOUDFLARE",
    "DNS_PROVIDER_OTHER",
    "DNS_PROVIDER_UNSURE",
    "DRAFT_TTL",
    "INTENT_CONNECT",
    "INTENT_NONE",
    "INTENT_PREPARE",
    "PROBE_TTL",
    "ROLE_PRIMARY",
    "ROLE_WWW",
    "SERVING_EVIDENCE_TTL",
    "AcquireCleanup",
    "AcquireLease",
    "AppMeta",
    "Binding",
    "Cleanup",
    "Conflict",
    "ConnectDomain",
    "CreateDraft",
    "DisconnectDomain",
    "Domain",
    "DomainStore",
    "DraftExpired",
    "Forbidden",
    "Group",
    "InvalidArgument",
    "Lease",
    "LeaseHeld",
    "NotFound",
    "NotVerified",
    "Observation",
    "PolicyDisabled",
    "ProbeExpectation",
    "RemoveDomain",
    "SelectApp",
    "ServingEvidence",
    "SetDNSProvider",
    "Stale",
    "StoreError",
    "ValidationRecord",
    "VerifyOwnership",
    "valid_claim_value",
    "valid_custom_hostname",
    "valid_request_id",
]

DEFAULT_CUSTOM_DOMAIN_LIMIT = 6
DRAFT_TTL = timedelta(days=7)
SERVING_EVIDENCE_TTL = timedelta(hours=24)
PROBE_TTL = timedelta(minutes=5)

ROLE_PRIMARY = "primary"
ROLE_WWW = "www"

DNS_PROVIDER_UNSURE = "unsure"
DNS_PROVIDER_CLOUDFLARE = "cloudflare"
DNS_PROVIDER_OTHER = "other"

INTENT_NONE = "none"
INTENT_PREPARE = "prepare"
INTENT_CONNECT = "connect"

CLEANUP_NONE = "none"
CLEANUP_PENDING = "pending"
CLEANUP_COMPLETE = "complete"

CREATE_NONE = "none"
CREATE_ATTEMPTED = "attempted"
CREATE_AMBIGUOUS = "ambiguous"
CREATE_OWNED = "owned"


class StoreError(Exception):
    """Base class for custom-domain store failures."""


class NotFound(StoreError):
    """The registration or hostname does not exist in the workspace."""


class Forbidden(StoreError):
    """The caller lacks the required workspace, creator or session authority."""


class Conflict(StoreError):
    """A duplicate claim, conflicting binding or unsafe state change."""


class HostnameTaken(Conflict):
    def __init__(self, same_workspace: bool) -> None:
        super().__init__("hostname already registered")
        self.same_workspace = same_workspace


class LimitReached(StoreError):
    """The reservation would exceed a hostname allowance."""


class Stale(StoreError):
    """A revision, generation or lease is no longer current."""


class DraftExpired(StoreError):
    """An unverified draft is past its expiry."""


class LeaseHeld(StoreError):
    """Another live process owns the reconciliation work."""


class NotVerified(StoreError):
    """Ownership is not verified yet."""


class InvalidArgument(StoreError, ValueError):
    """A caller argument is missing or malformed."""


class PolicyDisabled(StoreError):
    """Workspace policy blocks new or unfinished custom-domain work."""


@dataclass(frozen=True, slots=True)
class ValidationRecord:
    """One public provider instruction stored in ``validation_json``."""

    purpose: str
    type: str
    name: str
    value: str

    def as_dict(self) -> dict[str, str]:
        return {
            "purpose": self.purpose,
            "type": self.type,
            "name": self.name,
            "value": self.value,
        }


@dataclass(slots=True)
class Domain:
    """One hostname row in a registration group."""

    id: str
    group_id: str
    workspace_id: int
    hostname: str
    role: str
    verified_at: str | None
    verified_by: int | None
    provider_hostname_id: str
    provider_create_state: str
    provider_create_started_at: str | None
    provider_create_generation: int
    provider_status: str
    provider_ssl_status: str
    provider_error_code: str
    validation: list[ValidationRecord]
    provider_observed_at: str | None
    reconcile_owner: str
    reconcile_lease_expires_at: str | None
    reconcile_next_at: str | None
    reconcile_attempts: int
    reconcile_error_code: str
    serving_evidence_at: str | None
    serving_evidence_generation: int
    created_at: str
    updated_at: str
    connected_generation: int = 0

    @property
    def verified(self) -> bool:
        return self.verified_at is not None


@dataclass(slots=True)
class Group:
    """One workspace registration covering a primary and optional www host."""

    id: str
    workspace_id: int
    actor_id: int
    claim_value: str
    dns_provider: str
    draft_expires_at: str
    verified_at: str | None
    verified_by: int | None
    app_id: str | None
    intent: str
    generation: int
    revision: int
    removed_at: str | None
    cleanup_state: str
    cleanup_attempts: int
    cleanup_next_at: str | None
    cleanup_error_code: str
    cleanup_lease_owner: str
    cleanup_lease_expires_at: str | None
    created_at: str
    updated_at: str
    hostnames: list[Domain] = field(default_factory=list)
    setup: DNSInspection | None = None
    setup_checked_at: str | None = None

    @property
    def verified(self) -> bool:
        return self.verified_at is not None

    @property
    def removed(self) -> bool:
        return self.removed_at is not None

    def hostname(self, role: str) -> Domain | None:
        return next(
            (host for host in self.hostnames if host.role == role), None
        )


@dataclass(frozen=True, slots=True)
class Lease:
    domain_id: str
    group_id: str
    workspace_id: int
    hostname: str
    owner: str
    generation: int
    expires_at: datetime
    policy_revision: int = 0


@dataclass(frozen=True, slots=True)
class ProbeExpectation:
    hostname: str
    app_id: str
    nonce: str
    binding_generation: int
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class Cleanup:
    group_id: str
    workspace_id: int
    generation: int
    owner: str
    expires_at: datetime
    hostnames: tuple[Domain, ...]


@dataclass(frozen=True, slots=True)
class Binding:
    binding_id: str
    group_id: str
    workspace_id: int
    hostname: str
    app_id: str
    generation: int


@dataclass(frozen=True, slots=True)
class AppMeta:
    app_id: str
    name: str
    public: bool
    creator_id: int
    workspace_id: int
    deleted: bool
    deleting: bool
    desired: str
    state: str

    @property
    def exists(self) -> bool:
        return not self.deleted and not self.deleting


@dataclass(frozen=True, slots=True)
class CreateDraft:
    workspace_id: int
    actor_id: int
    session_id_hash: str
    primary_hostname: str
    include_www: bool
    dns_provider: str
    claim_value: str
    request_id: str
    workspace_limit: int
    installation_limit: int
    now: datetime
    app_id: str = ""
    setup: DNSInspection | None = None


@dataclass(frozen=True, slots=True)
class VerifyOwnership:
    workspace_id: int
    group_id: str
    actor_id: int
    session_id_hash: str
    expected_revision: int
    claim_value: str
    observed_at: datetime
    workspace_limit: int
    installation_limit: int
    now: datetime
    prepare_app: bool = False
    connect_app: bool = False
    policy_revision: int = 0


@dataclass(frozen=True, slots=True)
class SetDNSProvider:
    workspace_id: int
    group_id: str
    actor_id: int
    session_id_hash: str
    expected_revision: int
    dns_provider: str
    now: datetime


@dataclass(frozen=True, slots=True)
class SelectApp:
    workspace_id: int
    group_id: str
    actor_id: int
    session_id_hash: str
    app_id: str
    expected_revision: int
    now: datetime


@dataclass(frozen=True, slots=True)
class ConnectDomain:
    workspace_id: int
    group_id: str
    actor_id: int
    session_id_hash: str
    expected_revision: int
    now: datetime


@dataclass(frozen=True, slots=True)
class DisconnectDomain:
    workspace_id: int
    group_id: str
    actor_id: int
    session_id_hash: str
    expected_revision: int
    now: datetime


@dataclass(frozen=True, slots=True)
class RemoveDomain:
    workspace_id: int
    group_id: str
    actor_id: int
    session_id_hash: str
    expected_revision: int
    now: datetime


@dataclass(frozen=True, slots=True)
class AcquireLease:
    domain_id: str
    owner: str
    expected_generation: int
    ttl: timedelta
    now: datetime


@dataclass(frozen=True, slots=True)
class Observation:
    lease: Lease
    status: str
    ssl_status: str
    error_code: str
    validation: Sequence[ValidationRecord]
    next_attempt_at: datetime | None
    observed_at: datetime


@dataclass(frozen=True, slots=True)
class ServingEvidence:
    lease: Lease
    observed_at: datetime


@dataclass(frozen=True, slots=True)
class AcquireCleanup:
    group_id: str
    owner: str
    ttl: timedelta
    now: datetime


def _stamp(value: datetime) -> str:
    return stamp(value)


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


def _at_or_before(value: str | None, now: datetime) -> bool:
    parsed = _parse(value)
    return parsed is None or parsed <= now


def valid_custom_hostname(hostname: str) -> bool:
    """Accept only the normalized ASCII form the store persists."""
    if not hostname or len(hostname) > 253 or hostname != hostname.lower():
        return False
    if hostname.endswith("."):
        return False
    for label in hostname.split("."):
        if not label or len(label) > 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if any(
            not (("a" <= char <= "z") or ("0" <= char <= "9") or char == "-")
            for char in label
        ):
            return False
    return True


def valid_claim_value(value: str) -> bool:
    return bool(value) and len(value) <= 255 and all(
        0x21 <= ord(char) <= 0x7E for char in value
    )


def valid_request_id(value: str) -> bool:
    return bool(value) and len(value) <= 200 and all(
        ord(char) >= 0x20 and ord(char) != 0x7F for char in value
    )


def _add_fingerprint(hostname: str, include_www: bool, dns_provider: str) -> str:
    raw = (
        f"{len(hostname)}:{hostname}|"
        f"{'true' if include_www else 'false'}|{dns_provider}"
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def _truncate(value: str, limit: int) -> str:
    return value[:limit]


def _domain_from_row(row: CustomDomain, connected_generation: int = 0) -> Domain:
    validation: list[ValidationRecord] = []
    if row.validation_json:
        try:
            decoded = json.loads(row.validation_json)
        except ValueError as exc:
            raise StoreError("custom_domains.validation_json is malformed") from exc
        for record in decoded:
            validation.append(
                ValidationRecord(
                    purpose=str(record.get("purpose", "")),
                    type=str(record.get("type", "")),
                    name=str(record.get("name", "")),
                    value=str(record.get("value", "")),
                )
            )
    return Domain(
        id=row.id,
        group_id=row.group_id,
        workspace_id=row.workspace_id,
        hostname=row.hostname,
        role=row.role,
        verified_at=row.verified_at,
        verified_by=row.verified_by,
        provider_hostname_id=row.provider_hostname_id,
        provider_create_state=row.provider_create_state,
        provider_create_started_at=row.provider_create_started_at,
        provider_create_generation=row.provider_create_generation,
        provider_status=row.provider_status,
        provider_ssl_status=row.provider_ssl_status,
        provider_error_code=row.provider_error_code,
        validation=validation,
        provider_observed_at=row.provider_observed_at,
        reconcile_owner=row.reconcile_owner,
        reconcile_lease_expires_at=row.reconcile_lease_expires_at,
        reconcile_next_at=row.reconcile_next_at,
        reconcile_attempts=row.reconcile_attempts,
        reconcile_error_code=row.reconcile_error_code,
        serving_evidence_at=row.serving_evidence_at,
        serving_evidence_generation=row.serving_evidence_generation,
        created_at=row.created_at,
        updated_at=row.updated_at,
        connected_generation=int(connected_generation or 0),
    )


def _group_from_row(
    row: CustomDomainGroup,
    hosts: list[Domain],
    setup: CustomDomainAppSetup | None,
) -> Group:
    primary = next((host.hostname for host in hosts if host.role == ROLE_PRIMARY), "")
    return Group(
        id=row.id,
        workspace_id=row.workspace_id,
        actor_id=row.actor_id,
        claim_value=row.claim_value,
        dns_provider=row.dns_provider,
        draft_expires_at=row.draft_expires_at,
        verified_at=row.verified_at,
        verified_by=row.verified_by,
        app_id=row.app_id,
        intent=row.intent,
        generation=row.generation,
        revision=row.revision,
        removed_at=row.removed_at,
        cleanup_state=row.cleanup_state,
        cleanup_attempts=row.cleanup_attempts,
        cleanup_next_at=row.cleanup_next_at,
        cleanup_error_code=row.cleanup_error_code,
        cleanup_lease_owner=row.cleanup_lease_owner,
        cleanup_lease_expires_at=row.cleanup_lease_expires_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
        hostnames=hosts,
        setup=DNSInspection(
            primary, setup.zone, setup.provider, setup.routing_state, setup.previous_cname,
        ) if setup else None,
        setup_checked_at=setup.checked_at if setup else None,
    )


def _app_meta(row: App) -> AppMeta:
    return AppMeta(
        app_id=row.id,
        name=row.name,
        public=bool(row.public),
        creator_id=row.creator_id,
        workspace_id=row.workspace_id,
        deleted=row.deleted_at is not None,
        deleting=row.desired == "deleted",
        desired=row.desired,
        state=row.state,
    )


class DomainStore:
    """Authorize, fence and persist custom-domain changes."""

    def __init__(self, database: Database) -> None:
        self._db = database

    # -- reads ---------------------------------------------------------

    def actor_member(
        self,
        workspace_id: int,
        user_id: int,
        session_id_hash: str,
        now: datetime,
    ) -> None:
        """Recheck a live control session and current workspace membership."""
        with self._db.read() as session:
            _require_control_session(session, session_id_hash, user_id, now)
            _check_actor_workspace(session, user_id, workspace_id)

    def personal_owner(self, workspace_id: int, actor_id: int) -> bool:
        if workspace_id < 1 or actor_id < 1:
            return False
        with self._db.read() as session:
            try:
                _require_personal_owner(session, workspace_id, actor_id)
            except NotFound:
                return False
            except StoreError:
                raise
            return True

    def domains_allowed(self, workspace_id: int) -> bool:
        """Return the workspace custom-domain permission."""
        if workspace_id < 1:
            return True
        with self._db.read() as session:
            return domains_allowed(session, workspace_id)

    def policy_revision(self, workspace_id: int) -> int:
        """Return the saved policy revision for fencing stale work."""
        if workspace_id < 1:
            return 0
        with self._db.read() as session:
            return _workspace_policy_revision(session, workspace_id)

    def list_groups(self, workspace_id: int) -> list[Group]:
        if workspace_id < 1:
            raise InvalidArgument("workspace is required")
        with self._db.read() as session:
            rows = session.execute(
                select(CustomDomainGroup)
                .where(CustomDomainGroup.workspace_id == workspace_id)
                .order_by(
                    CustomDomainGroup.created_at, CustomDomainGroup.id
                )
            ).scalars().all()
            return [
                _group_from_row(
                    row, _load_hosts(session, row.id), session.get(CustomDomainAppSetup, row.id),
                )
                for row in rows
            ]

    def group(
        self, workspace_id: int, group_id: str
    ) -> Group:
        if workspace_id < 1 or not group_id:
            raise NotFound("custom domain not found")
        with self._db.read() as session:
            return _load_group(session, workspace_id, group_id)

    def app_meta(self, app_id: str) -> AppMeta | None:
        with self._db.read() as session:
            row = session.get(App, app_id)
            return _app_meta(row) if row is not None else None

    def app_group(self, workspace_id: int, app_id: str, now: datetime) -> Group | None:
        with self._db.read() as session:
            return _app_group(session, workspace_id, app_id, now)

    def hostname_claimed(self, hostname: str, group_id: str) -> bool:
        with self._db.read() as session:
            return session.scalar(select(CustomDomain.id).where(
                CustomDomain.hostname == hostname,
                CustomDomain.verified_at.is_not(None),
                CustomDomain.group_id != group_id,
            )) is not None

    def actor_created_app(self, workspace_id: int, actor_id: int) -> bool:
        with self._db.read() as session:
            apps = session.execute(
                select(App)
                .where(App.workspace_id == workspace_id)
                .order_by(App.created_at, App.id)
                .limit(50)
            ).scalars().all()
            return any(
                app.creator_id == actor_id
                and app.deleted_at is None
                and app.desired != "deleted"
                for app in apps
            )

    def binding_by_hostname(
        self, hostname: str, now: datetime
    ) -> Binding | None:
        if not valid_custom_hostname(hostname):
            return None
        with self._db.read() as session:
            domain = session.execute(
                select(CustomDomain).where(
                    CustomDomain.hostname == hostname,
                    CustomDomain.verified_at.is_not(None),
                )
            ).scalar_one_or_none()
            if domain is None:
                return None
            group = session.get(CustomDomainGroup, domain.group_id)
            if group is None:
                return None
            return Binding(
                binding_id=domain.id,
                group_id=group.id,
                workspace_id=domain.workspace_id,
                hostname=domain.hostname,
                app_id=group.app_id or "",
                generation=group.generation,
            )

    # -- registration writes ------------------------------------------

    def create_draft(self, params: CreateDraft) -> Group:
        result = self._create_draft(params)
        if isinstance(result, Conflict):
            raise result
        return result

    def _create_draft(self, params: CreateDraft) -> Group | Conflict:
        """Create or replay a draft, returning a terminal conflict to raise."""
        if (
            params.workspace_id < 1
            or params.actor_id < 1
            or not params.session_id_hash
            or params.workspace_limit < 1
            or params.installation_limit < 1
        ):
            raise InvalidArgument("incomplete custom domain request")
        if not valid_custom_hostname(params.primary_hostname):
            raise InvalidArgument("invalid custom hostname")
        if not valid_claim_value(params.claim_value):
            raise InvalidArgument("invalid ownership claim")
        dns_provider = params.dns_provider or DNS_PROVIDER_UNSURE
        if dns_provider not in {
            DNS_PROVIDER_CLOUDFLARE,
            DNS_PROVIDER_OTHER,
            DNS_PROVIDER_UNSURE,
        }:
            raise InvalidArgument("unknown dns provider")
        www_hostname = ""
        if params.include_www:
            www_hostname = "www." + params.primary_hostname
            if not valid_custom_hostname(www_hostname):
                raise InvalidArgument("invalid www hostname")
        now = params.now
        fingerprint = _add_fingerprint(
            params.primary_hostname, params.include_www, dns_provider
        )
        if params.setup is not None:
            if (
                not params.app_id or params.include_www
                or params.setup.hostname != params.primary_hostname
                or params.setup.provider not in SETUP_PROVIDERS
            ):
                raise InvalidArgument("invalid app domain setup")
            fingerprint = hashlib.sha256(
                f"{fingerprint}:{params.app_id}:{params.setup.provider}".encode()
            ).hexdigest()
        with self._db.write() as session:
            if params.setup is None:
                _require_owner(
                    session, params.workspace_id, params.actor_id, params.session_id_hash, now,
                )
            else:
                _require_creator(
                    session, params.workspace_id, params.actor_id, params.session_id_hash, now,
                )
                _owned_app(session, params.workspace_id, params.actor_id, params.app_id)
            _require_domains_allowed(session, params.workspace_id)
            if params.request_id:
                if not valid_request_id(params.request_id):
                    raise InvalidArgument("invalid request id")
                receipt = session.get(
                    CustomDomainAddReceipt,
                    (
                        params.workspace_id,
                        params.actor_id,
                        params.request_id,
                    ),
                )
                if receipt is not None:
                    if receipt.fingerprint != fingerprint:
                        return Conflict("request identity reused")
                    if not receipt.group_id or receipt.terminal_at:
                        return Conflict("request identity is terminal")
                    group = _load_group(
                        session, params.workspace_id, receipt.group_id
                    )
                    if group.removed or (
                        not group.verified
                        and not _after(group.draft_expires_at, now)
                    ):
                        _terminal_receipt_group(
                            session, group.id, now
                        )
                        return Conflict("request identity expired")
                    return group
            _expire_drafts(session, params.workspace_id, now)
            if params.setup is not None:
                current = _app_group(session, params.workspace_id, params.app_id, now)
                if current is not None:
                    raise Conflict("app already has a domain setup")
                scope = session.execute(
                    select(CustomDomain.workspace_id).where(
                        CustomDomain.hostname == params.primary_hostname,
                        (CustomDomain.verified_at.is_not(None))
                        | (CustomDomain.workspace_id == params.workspace_id),
                    ).limit(1)
                ).scalar_one_or_none()
                if scope is not None:
                    raise HostnameTaken(scope == params.workspace_id)
            reused = _find_reusable(
                session,
                params.workspace_id,
                params.actor_id,
                params.primary_hostname,
                params.include_www,
                now,
            )
            if reused is not None:
                if reused.setup is not None:
                    raise Conflict("hostname already has an app setup")
                if params.request_id:
                    _insert_receipt(
                        session,
                        params.workspace_id,
                        params.actor_id,
                        params.request_id,
                        fingerprint,
                        reused.id,
                        now,
                    )
                return reused
            count = session.scalar(
                select(func.count())
                .select_from(CustomDomain)
                .where(CustomDomain.workspace_id == params.workspace_id)
            )
            add = 2 if params.include_www else 1
            if (count or 0) + add > params.workspace_limit:
                raise LimitReached("workspace custom domain limit")
            for hostname in filter(
                None, (params.primary_hostname, www_hostname)
            ):
                existing = session.scalar(
                    select(CustomDomain.id).where(
                        CustomDomain.workspace_id == params.workspace_id,
                        CustomDomain.hostname == hostname,
                    )
                )
                if existing is not None:
                    raise Conflict("hostname already registered")
            group_id = _new_id("cdg_")
            primary_id = _new_id("cdm_")
            www_id = _new_id("cdm_") if params.include_www else ""
            draft_expires = _stamp(now + DRAFT_TTL)
            created = _stamp(now)
            session.add(
                CustomDomainGroup(
                    id=group_id,
                    workspace_id=params.workspace_id,
                    actor_id=params.actor_id,
                    claim_value=params.claim_value,
                    dns_provider=dns_provider,
                    draft_expires_at=draft_expires,
                    verified_at=None,
                    verified_by=None,
                    app_id=params.app_id or None,
                    intent=INTENT_NONE,
                    generation=0,
                    revision=0,
                    removed_at=None,
                    cleanup_state=CLEANUP_NONE,
                    cleanup_attempts=0,
                    cleanup_next_at=None,
                    cleanup_error_code="",
                    cleanup_lease_owner="",
                    cleanup_lease_expires_at=None,
                    created_at=created,
                    updated_at=created,
                )
            )
            session.flush()
            if params.setup is not None:
                session.add(CustomDomainAppSetup(
                    group_id=group_id, provider=params.setup.provider,
                    zone=params.setup.zone, routing_state=params.setup.routing_state,
                    previous_cname=params.setup.previous_cname,
                    checked_at=None, ready_mail_generation=0,
                ))
            _insert_host(
                session,
                primary_id,
                group_id,
                params.workspace_id,
                params.primary_hostname,
                ROLE_PRIMARY,
                created,
            )
            if params.include_www:
                _insert_host(
                    session,
                    www_id,
                    group_id,
                    params.workspace_id,
                    www_hostname,
                    ROLE_WWW,
                    created,
                )
            if params.request_id:
                _insert_receipt(
                    session,
                    params.workspace_id,
                    params.actor_id,
                    params.request_id,
                    fingerprint,
                    group_id,
                    now,
                )
            hostnames = ", ".join(
                filter(None, (params.primary_hostname, www_hostname))
            )
            record_history(
                session, params.workspace_id, params.actor_id, "domain_added", now,
                detail=f"{group_id}; {hostnames}",
                source="dashboard", domain_group_id=group_id, domain_id=primary_id,
                hostname=params.primary_hostname, app_id=params.app_id,
            )
            session.flush()
        return self.group(params.workspace_id, group_id)

    def verify_ownership(self, params: VerifyOwnership) -> Group:
        if not valid_claim_value(params.claim_value):
            raise InvalidArgument("invalid ownership claim")
        with self._db.write() as session:
            group = _load_group(
                session, params.workspace_id, params.group_id
            )
            if group.setup is None:
                _require_owner(
                    session, params.workspace_id, params.actor_id, params.session_id_hash, params.now,
                )
            else:
                if params.session_id_hash:
                    _require_control_session(
                        session, params.session_id_hash, params.actor_id, params.now,
                    )
                if group.actor_id != params.actor_id or not group.app_id:
                    raise Forbidden("caller did not start setup")
                _check_actor_workspace(session, params.actor_id, params.workspace_id)
                app = _owned_app(session, params.workspace_id, params.actor_id, group.app_id)
            if group.verified:
                if group.claim_value != params.claim_value:
                    raise Conflict("claim changed")
                return group
            _require_domains_allowed(session, params.workspace_id)
            if params.policy_revision != _workspace_policy_revision(
                session, params.workspace_id
            ):
                raise Stale("hosting policy changed")
            if group.removed:
                raise Conflict("registration was removed")
            if not _after(group.draft_expires_at, params.now):
                raise DraftExpired("ownership draft expired")
            if group.revision != params.expected_revision:
                raise Stale("domain revision changed")
            if group.claim_value != params.claim_value:
                raise Conflict("claim mismatch")
            if group.setup is not None:
                current = _app_group(session, group.workspace_id, group.app_id, params.now)
                if current is None or current.id != group.id:
                    raise Conflict("app is bound to another domain")
                taken = session.scalar(select(CustomDomain.id).where(
                    CustomDomain.hostname == group.setup.hostname,
                    CustomDomain.verified_at.is_not(None),
                    CustomDomain.group_id != group.id,
                ))
                if taken is not None:
                    raise HostnameTaken(False)
            verified = session.scalar(
                select(func.count())
                .select_from(CustomDomain)
                .where(CustomDomain.verified_at.is_not(None))
            )
            if (verified or 0) + len(group.hostnames) > params.installation_limit:
                raise LimitReached("installation custom domain limit")
            stamp_now = _stamp(params.now)
            next_intent = group.intent
            generation = group.generation
            if group.setup is not None and params.prepare_app:
                next_intent = INTENT_PREPARE
                generation += 1
                if (
                    params.connect_app and group.setup.routing_state == "empty"
                    and app.desired == "running"
                ):
                    next_intent = INTENT_CONNECT
            result = session.execute(
                update(CustomDomain)
                .where(
                    CustomDomain.group_id == params.group_id,
                    CustomDomain.verified_at.is_(None),
                )
                .values(
                    verified_at=stamp_now,
                    verified_by=params.actor_id,
                    reconcile_next_at=stamp_now,
                    updated_at=stamp_now,
                )
            )
            if result.rowcount != len(group.hostnames):
                raise Conflict("hostname claim changed")
            session.execute(
                update(CustomDomainGroup)
                .where(
                    CustomDomainGroup.id == params.group_id,
                    CustomDomainGroup.verified_at.is_(None),
                )
                .values(
                    verified_at=stamp_now,
                    verified_by=params.actor_id,
                    intent=next_intent,
                    generation=generation,
                    revision=CustomDomainGroup.revision + 1,
                    updated_at=stamp_now,
                )
            )
            try:
                session.flush()
            except IntegrityError as exc:
                raise Conflict("hostname already verified") from exc
            action = (
                "domain_verified"
                if params.session_id_hash
                else "domain_verified_automatically"
            )
            record_history(
                session, params.workspace_id, params.actor_id, action,
                params.now, detail=_group_detail(group),
            )
        return self.group(params.workspace_id, params.group_id)

    def set_dns_provider(self, params: SetDNSProvider) -> Group:
        if params.dns_provider not in SETUP_PROVIDERS:
            raise InvalidArgument("unknown dns provider")
        with self._db.write() as session:
            group = _load_group(
                session, params.workspace_id, params.group_id
            )
            _require_group_owner(
                session, group, params.actor_id, params.session_id_hash, params.now,
            )
            if group.removed:
                raise Conflict("registration was removed")
            if group.revision != params.expected_revision:
                raise Stale("domain revision changed")
            current = group.setup.provider if group.setup else group.dns_provider
            if current == params.dns_provider:
                return group
            provider = params.dns_provider
            if group.setup is not None:
                setup = session.get(CustomDomainAppSetup, group.id)
                setup.provider = provider
                if provider in ("godaddy", "porkbun"):
                    provider = DNS_PROVIDER_OTHER
            elif provider not in (DNS_PROVIDER_CLOUDFLARE, DNS_PROVIDER_OTHER, DNS_PROVIDER_UNSURE):
                raise InvalidArgument("unsupported DNS provider for this registration")
            result = session.execute(
                update(CustomDomainGroup)
                .where(
                    CustomDomainGroup.id == params.group_id,
                    CustomDomainGroup.revision == params.expected_revision,
                    CustomDomainGroup.removed_at.is_(None),
                )
                .values(
                    dns_provider=provider,
                    revision=CustomDomainGroup.revision + 1,
                    updated_at=_stamp(params.now),
                )
            )
            if result.rowcount != 1:
                raise Stale("domain revision changed")
            record_history(
                session, params.workspace_id, params.actor_id,
                "domain_dns_provider_changed", params.now,
                detail=f"{group.id}: {current} -> {params.dns_provider}",
            )
        return self.group(params.workspace_id, params.group_id)

    def select_app(self, params: SelectApp) -> Group:
        with self._db.write() as session:
            group = _load_group(
                session, params.workspace_id, params.group_id
            )
            _require_creator(
                session,
                params.workspace_id,
                params.actor_id,
                params.session_id_hash,
                params.now,
            )
            _require_domains_allowed(session, params.workspace_id)
            if not group.verified:
                raise NotVerified("ownership is not verified")
            if group.removed:
                raise Conflict("registration was removed")
            if group.revision != params.expected_revision:
                raise Stale("domain revision changed")
            if group.setup is not None and (
                group.actor_id != params.actor_id or group.app_id not in (None, params.app_id)
            ):
                raise Forbidden("app setup belongs to another creator")
            app = session.get(App, params.app_id)
            if app is None:
                raise Conflict("app not found")
            meta = _app_meta(app)
            if (
                meta.workspace_id != params.workspace_id
                or meta.creator_id != params.actor_id
            ):
                raise Forbidden("app does not belong to the caller")
            if not meta.exists:
                raise Conflict("app is deleted or deleting")
            other = _app_group(session, params.workspace_id, params.app_id, params.now)
            if other is not None and other.id != group.id:
                raise Conflict("app is bound to another domain")
            _revoke_auth(session, params.group_id)
            result = session.execute(
                update(CustomDomainGroup)
                .where(
                    CustomDomainGroup.id == params.group_id,
                    CustomDomainGroup.revision == params.expected_revision,
                )
                .values(
                    app_id=params.app_id,
                    intent=INTENT_PREPARE,
                    generation=CustomDomainGroup.generation + 1,
                    revision=CustomDomainGroup.revision + 1,
                    updated_at=_stamp(params.now),
                )
            )
            if result.rowcount != 1:
                raise Stale("domain revision changed")
            try:
                session.flush()
            except IntegrityError as exc:
                raise Conflict("app is already bound") from exc
            record_history(
                session, params.workspace_id, params.actor_id,
                "domain_app_selected", params.now,
                detail=f"{group.id}; app {params.app_id}",
            )
        return self.group(params.workspace_id, params.group_id)

    def request_connection(self, params: ConnectDomain) -> Group:
        return self._set_intent(params, INTENT_CONNECT)

    def _set_intent(
        self, params: ConnectDomain, intent: str
    ) -> Group:
        with self._db.write() as session:
            group = _load_group(
                session, params.workspace_id, params.group_id
            )
            _require_creator(
                session,
                params.workspace_id,
                params.actor_id,
                params.session_id_hash,
                params.now,
            )
            _require_domains_allowed(session, params.workspace_id)
            if not group.verified:
                raise NotVerified("ownership is not verified")
            if group.removed:
                raise Conflict("registration was removed")
            if group.revision != params.expected_revision:
                raise Stale("domain revision changed")
            if not group.app_id:
                raise Conflict("domain has no app")
            app = session.get(App, group.app_id)
            if app is None:
                raise Conflict("app not found")
            meta = _app_meta(app)
            if meta.workspace_id != params.workspace_id or not meta.exists:
                raise Conflict("app is unavailable")
            if meta.creator_id != params.actor_id:
                raise Forbidden("caller did not create the app")
            if intent == INTENT_CONNECT and meta.desired != "running":
                raise Conflict("app is not running")
            if group.setup is not None and group.intent != INTENT_PREPARE:
                raise Conflict("prepare the domain before requesting a connection")
            if (
                group.setup is not None and group.setup.routing_state != "empty"
                and not all(host.provider_ssl_status == "active" for host in group.hostnames)
            ):
                raise Conflict("HTTPS must be ready before switching a website")
            result = session.execute(
                update(CustomDomainGroup)
                .where(
                    CustomDomainGroup.id == params.group_id,
                    CustomDomainGroup.revision == params.expected_revision,
                    CustomDomainGroup.removed_at.is_(None),
                )
                .values(
                    intent=intent,
                    generation=CustomDomainGroup.generation + 1,
                    revision=CustomDomainGroup.revision + 1,
                    updated_at=_stamp(params.now),
                )
            )
            if result.rowcount != 1:
                raise Stale("domain revision changed")
            session.execute(
                update(CustomDomain).where(CustomDomain.group_id == group.id)
                .values(reconcile_next_at=_stamp(params.now))
            )
            record_history(
                session, params.workspace_id, params.actor_id,
                f"domain_{intent}_requested", params.now,
                detail=f"{group.id}; app {group.app_id}",
            )
        return self.group(params.workspace_id, params.group_id)

    def disconnect(self, params: DisconnectDomain) -> Group:
        with self._db.write() as session:
            group = _load_group(
                session, params.workspace_id, params.group_id
            )
            try:
                _require_group_owner(
                    session, group, params.actor_id, params.session_id_hash, params.now,
                )
            except Forbidden:
                _require_creator(
                    session,
                    params.workspace_id,
                    params.actor_id,
                    params.session_id_hash,
                    params.now,
                )
                if not group.app_id:
                    raise Forbidden("no bound app") from None
                app = session.get(App, group.app_id)
                if app is None:
                    raise Forbidden("no bound app") from None
                meta = _app_meta(app)
                if (
                    meta.creator_id != params.actor_id
                    or meta.workspace_id != params.workspace_id
                ):
                    raise Forbidden("caller did not create the app") from None
            if group.removed:
                raise Conflict("registration was removed")
            if group.revision != params.expected_revision:
                raise Stale("domain revision changed")
            if group.intent == INTENT_NONE:
                raise Conflict("domain is not connected")
            _revoke_auth(session, params.group_id)
            result = session.execute(
                update(CustomDomainGroup)
                .where(
                    CustomDomainGroup.id == params.group_id,
                    CustomDomainGroup.revision == params.expected_revision,
                    CustomDomainGroup.removed_at.is_(None),
                )
                .values(
                    intent=INTENT_NONE,
                    generation=CustomDomainGroup.generation + 1,
                    revision=CustomDomainGroup.revision + 1,
                    updated_at=_stamp(params.now),
                )
            )
            if result.rowcount != 1:
                raise Stale("domain revision changed")
            record_history(
                session, params.workspace_id, params.actor_id,
                "domain_disconnect_requested", params.now,
                detail=_group_detail(group),
                source="dashboard", domain_group_id=group.id, app_id=group.app_id,
                generation=group.generation + 1,
            )
        return self.group(params.workspace_id, params.group_id)

    def remove(self, params: RemoveDomain) -> Group:
        with self._db.write() as session:
            group = _load_group(
                session, params.workspace_id, params.group_id
            )
            _require_group_owner(
                session, group, params.actor_id, params.session_id_hash, params.now,
            )
            if group.removed:
                return group
            if group.revision != params.expected_revision:
                raise Stale("domain revision changed")
            if not group.verified:
                _revoke_auth(session, params.group_id)
                _terminal_receipt_group(session, params.group_id, params.now)
                session.execute(
                    delete(CustomDomainGroup).where(
                        CustomDomainGroup.id == params.group_id
                    )
                )
                record_history(
                    session, params.workspace_id, params.actor_id,
                    "domain_removed", params.now, detail=_group_detail(group),
                    source="dashboard", domain_group_id=group.id, app_id=group.app_id,
                    generation=group.generation,
                )
                return replace(
                    group,
                    removed_at=_stamp(params.now),
                    cleanup_state=CLEANUP_COMPLETE,
                    app_id=None,
                    intent=INTENT_NONE,
                )
            provider_work = group.intent in {
                INTENT_PREPARE,
                INTENT_CONNECT,
            }
            for host in group.hostnames:
                if (
                    host.provider_hostname_id
                    or host.provider_create_state != CREATE_NONE
                    or host.provider_observed_at is not None
                    or host.provider_status
                    or host.provider_ssl_status
                ):
                    provider_work = True
            _revoke_auth(session, params.group_id)
            _terminal_receipt_group(session, params.group_id, params.now)
            if not provider_work:
                session.execute(
                    delete(CustomDomainGroup).where(
                        CustomDomainGroup.id == params.group_id
                    )
                )
                record_history(
                    session, params.workspace_id, params.actor_id,
                    "domain_removed", params.now, detail=_group_detail(group),
                    source="dashboard", domain_group_id=group.id, app_id=group.app_id,
                    generation=group.generation,
                )
                return replace(
                    group,
                    removed_at=_stamp(params.now),
                    cleanup_state=CLEANUP_COMPLETE,
                    app_id=None,
                    intent=INTENT_NONE,
                )
            stamp_now = _stamp(params.now)
            session.execute(
                update(CustomDomainGroup)
                .where(
                    CustomDomainGroup.id == params.group_id,
                    CustomDomainGroup.revision == params.expected_revision,
                )
                .values(
                    app_id=None,
                    intent=INTENT_NONE,
                    generation=CustomDomainGroup.generation + 1,
                    revision=CustomDomainGroup.revision + 1,
                    removed_at=stamp_now,
                    cleanup_state=CLEANUP_PENDING,
                    cleanup_next_at=stamp_now,
                    updated_at=stamp_now,
                )
            )
            record_history(
                session, params.workspace_id, params.actor_id,
                "domain_removed", params.now, detail=_group_detail(group),
                source="dashboard", domain_group_id=group.id, app_id=group.app_id,
                generation=group.generation + 1,
            )
        return self.group(params.workspace_id, params.group_id)

    # -- leases --------------------------------------------------------

    def acquire_lease(self, params: AcquireLease) -> Lease:
        if not params.domain_id or not params.owner or params.ttl <= timedelta(0):
            raise InvalidArgument("incomplete lease request")
        with self._db.write() as session:
            row = session.execute(
                select(CustomDomain, CustomDomainGroup)
                .join(
                    CustomDomainGroup,
                    CustomDomainGroup.id == CustomDomain.group_id,
                )
                .where(CustomDomain.id == params.domain_id)
            ).one_or_none()
            if row is None:
                raise NotFound("custom domain not found")
            domain, group = row
            if domain.verified_at is None:
                raise NotVerified("ownership is not verified")
            _require_work_allowed(session, group, domain)
            if params.expected_generation != group.generation:
                raise Stale("binding generation changed")
            if (
                _after(domain.reconcile_lease_expires_at, params.now)
                and domain.reconcile_owner
                and domain.reconcile_owner != params.owner
            ):
                raise LeaseHeld("provider lease is held")
            expires_at = params.now + params.ttl
            policy_revision = _workspace_policy_revision(
                session, group.workspace_id
            )
            session.execute(
                update(CustomDomain)
                .where(CustomDomain.id == params.domain_id)
                .values(
                    reconcile_owner=params.owner,
                    reconcile_lease_expires_at=_stamp(expires_at),
                    updated_at=_stamp(params.now),
                )
            )
            return Lease(
                domain_id=params.domain_id,
                group_id=group.id,
                workspace_id=domain.workspace_id,
                hostname=domain.hostname,
                owner=params.owner,
                generation=group.generation,
                expires_at=expires_at,
                policy_revision=policy_revision,
            )

    def release_lease(self, lease: Lease, now: datetime) -> None:
        if not lease.domain_id or not lease.owner:
            return
        with self._db.write() as session:
            session.execute(
                update(CustomDomain)
                .where(
                    CustomDomain.id == lease.domain_id,
                    CustomDomain.reconcile_owner == lease.owner,
                )
                .values(
                    reconcile_owner="",
                    reconcile_lease_expires_at=None,
                    updated_at=_stamp(now),
                )
            )

    def begin_provider_create(self, lease: Lease, now: datetime) -> None:
        with self._db.write() as session:
            _require_lease(session, lease, now)
            domain = session.get(CustomDomain, lease.domain_id)
            if domain is None:
                raise NotFound("custom domain not found")
            group = session.get(CustomDomainGroup, domain.group_id)
            if group is None:
                raise NotFound("custom domain not found")
            _require_work_allowed(session, group, domain)
            _require_lease_policy(session, group, domain, lease)
            if (
                domain.provider_hostname_id
                or domain.provider_create_state
                in {CREATE_ATTEMPTED, CREATE_AMBIGUOUS, CREATE_OWNED}
            ):
                raise Conflict("provider create already started")
            result = session.execute(
                update(CustomDomain)
                .where(
                    CustomDomain.id == lease.domain_id,
                    CustomDomain.provider_hostname_id == "",
                    CustomDomain.provider_create_state == CREATE_NONE,
                )
                .values(
                    provider_create_state=CREATE_ATTEMPTED,
                    provider_create_started_at=_stamp(now),
                    provider_create_generation=lease.generation,
                    updated_at=_stamp(now),
                )
            )
            if result.rowcount != 1:
                raise Conflict("provider create state changed")

    def mark_provider_create_ambiguous(
        self, lease: Lease, now: datetime
    ) -> None:
        with self._db.write() as session:
            _require_lease(session, lease, now)
            domain = session.get(CustomDomain, lease.domain_id)
            if domain is None:
                raise NotFound("custom domain not found")
            if domain.provider_create_state == CREATE_AMBIGUOUS:
                return
            if (
                domain.provider_hostname_id
                or domain.provider_create_state != CREATE_ATTEMPTED
            ):
                raise Conflict("provider create state changed")
            session.execute(
                update(CustomDomain)
                .where(
                    CustomDomain.id == lease.domain_id,
                    CustomDomain.provider_create_state == CREATE_ATTEMPTED,
                    CustomDomain.provider_hostname_id == "",
                )
                .values(
                    provider_create_state=CREATE_AMBIGUOUS,
                    updated_at=_stamp(now),
                )
            )

    def bind_provider_hostname(
        self,
        domain_id: str,
        lease: Lease,
        provider_hostname_id: str,
        now: datetime,
    ) -> None:
        if not domain_id or not provider_hostname_id or len(provider_hostname_id) > 255:
            raise InvalidArgument("invalid provider hostname id")
        with self._db.write() as session:
            _require_lease(session, lease, now)
            domain = session.get(CustomDomain, domain_id)
            if domain is None:
                raise NotFound("custom domain not found")
            if (
                domain.provider_hostname_id
                and domain.provider_hostname_id != provider_hostname_id
            ):
                raise Conflict("provider hostname changed")
            if (
                not domain.provider_hostname_id
                and (
                    domain.provider_create_state != CREATE_ATTEMPTED
                    or domain.provider_create_generation != lease.generation
                )
            ):
                raise Conflict("provider create state changed")
            try:
                session.execute(
                    update(CustomDomain)
                    .where(CustomDomain.id == domain_id)
                    .values(
                        provider_hostname_id=provider_hostname_id,
                        provider_create_state=CREATE_OWNED,
                        updated_at=_stamp(now),
                    )
                )
                session.flush()
            except IntegrityError as exc:
                raise Conflict("provider hostname already bound") from exc

    def record_observation(self, params: Observation) -> Domain:
        if not params.observed_at:
            raise InvalidArgument("observation time is required")
        for record in params.validation:
            if (
                len(record.purpose) > 32
                or len(record.type) > 32
                or len(record.name) > 253
                or len(record.value) > 1024
            ):
                raise InvalidArgument("oversized validation record")
        encoded = json.dumps(
            [record.as_dict() for record in params.validation],
            separators=(",", ":"),
        )
        with self._db.write() as session:
            domain, group = _require_lease(session, params.lease, params.observed_at)
            if group.removed_at is not None:
                raise Conflict("registration was removed")
            if domain.serving_evidence_at and not _after(
                domain.serving_evidence_at, params.observed_at - SERVING_EVIDENCE_TTL,
            ):
                _clear_serving_evidence(session, group, domain, params.observed_at)
            next_at = (
                _stamp(params.next_attempt_at)
                if params.next_attempt_at is not None
                else None
            )
            observed = _stamp(params.observed_at)
            session.execute(
                update(CustomDomain)
                .where(CustomDomain.id == params.lease.domain_id)
                .values(
                    provider_status=_truncate(params.status, 64),
                    provider_ssl_status=_truncate(params.ssl_status, 64),
                    provider_error_code=_truncate(params.error_code, 128),
                    validation_json=encoded,
                    provider_observed_at=observed,
                    reconcile_attempts=CustomDomain.reconcile_attempts + 1,
                    reconcile_error_code=_truncate(params.error_code, 128),
                    reconcile_next_at=next_at,
                    updated_at=observed,
                )
            )
            session.flush()
            session.expire_all()
            refreshed = session.get(CustomDomain, params.lease.domain_id)
            if refreshed is None:
                raise NotFound("custom domain not found")
            connection = session.get(CustomDomainConnection, refreshed.id)
            return _domain_from_row(
                refreshed,
                connection.connected_generation if connection is not None else 0,
            )

    def record_serving_evidence(self, params: ServingEvidence) -> None:
        with self._db.write() as session:
            _require_lease(session, params.lease, params.observed_at)
            row = session.execute(
                select(CustomDomain, CustomDomainGroup, App)
                .join(
                    CustomDomainGroup,
                    CustomDomainGroup.id == CustomDomain.group_id,
                )
                .outerjoin(App, App.id == CustomDomainGroup.app_id)
                .where(CustomDomain.id == params.lease.domain_id)
            ).one_or_none()
            if row is None:
                raise NotFound("custom domain not found")
            domain, group, app = row
            if (
                domain.verified_at is None
                or group.verified_at is None
                or not group.app_id
                or group.removed_at is not None
                or group.intent != INTENT_CONNECT
            ):
                raise NotVerified("binding is not connected")
            if (
                app is None
                or app.workspace_id != group.workspace_id
                or app.deleted_at is not None
                or app.desired == "deleted"
            ):
                raise Conflict("bound app is unavailable")
            _require_work_allowed(session, group, domain)
            _require_lease_policy(session, group, domain, params.lease)
            previous = _serving_state(session, group, domain)
            observed = _stamp(params.observed_at)
            session.execute(
                update(CustomDomain)
                .where(CustomDomain.id == params.lease.domain_id)
                .values(
                    serving_evidence_at=observed,
                    serving_evidence_generation=params.lease.generation,
                    updated_at=observed,
                )
            )
            connection = session.get(CustomDomainConnection, domain.id)
            if connection is None:
                session.add(CustomDomainConnection(
                    domain_id=domain.id,
                    connected_generation=params.lease.generation,
                ))
            else:
                connection.connected_generation = params.lease.generation
            _record_serving_change(session, group, domain, params.observed_at, previous, "serving")

    def clear_serving_evidence(
        self, domain_id: str, lease: Lease, now: datetime
    ) -> None:
        if not domain_id or domain_id != lease.domain_id:
            raise NotFound("custom domain not found")
        with self._db.write() as session:
            domain, group = _require_lease(session, lease, now)
            _clear_serving_evidence(session, group, domain, now)

    def probe_expectation(
        self, lease: Lease, hostname: str, now: datetime
    ) -> ProbeExpectation:
        if not valid_custom_hostname(hostname):
            raise NotFound("custom domain not found")
        with self._db.write() as session:
            _require_lease(session, lease, now)
            domain = session.execute(
                select(CustomDomain).where(
                    CustomDomain.hostname == hostname,
                    CustomDomain.verified_at.is_not(None),
                )
            ).scalar_one_or_none()
            if domain is None:
                raise NotFound("custom domain not found")
            if domain.id != lease.domain_id:
                raise Stale("binding generation changed")
            group = session.get(CustomDomainGroup, domain.group_id)
            if group is None:
                raise NotFound("custom domain not found")
            _require_live_binding(
                session, domain, group, group.app_id or "", group.generation
            )
            _require_lease_policy(session, group, domain, lease)
            nonce = "probe_" + secrets.token_hex(16)
            expires_at = now + PROBE_TTL
            _upsert_probe(
                session,
                hostname,
                domain.id,
                group.id,
                group.app_id or "",
                group.generation,
                _probe_hash(nonce),
                _stamp(expires_at),
                _stamp(now),
            )
            return ProbeExpectation(
                hostname=hostname,
                app_id=group.app_id or "",
                nonce=nonce,
                binding_generation=group.generation,
                expires_at=expires_at,
            )

    def validate_probe(
        self, hostname: str, generation: int, nonce: str, now: datetime
    ) -> None:
        if not valid_custom_hostname(hostname) or not nonce:
            raise Stale("probe is stale")
        with self._db.read() as session:
            row = session.execute(
                select(
                    CustomDomainProbe,
                    CustomDomainGroup,
                    CustomDomain,
                )
                .join(
                    CustomDomainGroup,
                    CustomDomainGroup.id == CustomDomainProbe.group_id,
                )
                .join(
                    CustomDomain,
                    CustomDomain.id == CustomDomainProbe.domain_id,
                )
                .where(CustomDomainProbe.hostname == hostname)
            ).one_or_none()
            if row is None:
                raise Stale("probe is stale")
            probe, group, domain = row
            if (
                probe.generation != generation
                or group.generation != generation
                or not _after(probe.expires_at, now)
                or group.verified_at is None
                or domain.verified_at is None
                or group.removed_at is not None
                or group.intent != INTENT_CONNECT
                or not secrets.compare_digest(
                    probe.nonce_hash, _probe_hash(nonce)
                )
            ):
                raise Stale("probe is stale")

    def invalidate_runtime_evidence(self, now: datetime) -> int:
        with self._db.write() as session:
            session.execute(delete(CustomDomainProbe))
            stamp_now = _stamp(now)
            result = session.execute(
                update(CustomDomain).values(
                    provider_status="",
                    provider_ssl_status="",
                    provider_error_code="",
                    validation_json="[]",
                    provider_observed_at=None,
                    serving_evidence_at=None,
                    serving_evidence_generation=0,
                    reconcile_owner="",
                    reconcile_lease_expires_at=None,
                    reconcile_next_at=stamp_now,
                    updated_at=stamp_now,
                )
            )
            session.execute(
                update(CustomDomainGroup).values(
                    cleanup_lease_owner="",
                    cleanup_lease_expires_at=None,
                    updated_at=stamp_now,
                )
            )
            return result.rowcount or 0

    def due_domains(
        self, now: datetime, limit: int
    ) -> list[Domain]:
        if limit < 1 or limit > 1000:
            raise InvalidArgument("invalid limit")
        with self._db.read() as session:
            rows = session.execute(
                select(CustomDomain, CustomDomainConnection.connected_generation)
                .join(
                    CustomDomainGroup,
                    CustomDomainGroup.id == CustomDomain.group_id,
                )
                .outerjoin(
                    WorkspacePolicy,
                    WorkspacePolicy.workspace_id == CustomDomainGroup.workspace_id,
                )
                .outerjoin(
                    CustomDomainConnection,
                    CustomDomainConnection.domain_id == CustomDomain.id,
                )
                .where(
                    CustomDomain.verified_at.is_not(None),
                    CustomDomainGroup.verified_at.is_not(None),
                    CustomDomainGroup.removed_at.is_(None),
                    CustomDomainGroup.intent.in_(
                        (INTENT_PREPARE, INTENT_CONNECT)
                    ),
                    (CustomDomain.reconcile_next_at.is_(None))
                    | (CustomDomain.reconcile_next_at <= _stamp(now)),
                    or_(
                        WorkspacePolicy.workspace_id.is_(None),
                        WorkspacePolicy.custom_domains_enabled == 1,
                        and_(
                            CustomDomainGroup.intent == INTENT_CONNECT,
                            CustomDomainGroup.verified_at.is_not(None),
                            CustomDomainGroup.removed_at.is_(None),
                            CustomDomain.verified_at.is_not(None),
                            CustomDomainConnection.connected_generation
                            == CustomDomainGroup.generation,
                            CustomDomainGroup.generation > 0,
                        ),
                    ),
                )
                .order_by(CustomDomain.reconcile_next_at, CustomDomain.id)
                .limit(limit)
            ).all()
            return [
                _domain_from_row(row, connected or 0)
                for row, connected in rows
            ]

    def due_ownership_checks(self, now: datetime) -> list[Group]:
        with self._db.read() as session:
            rows = session.execute(
                select(CustomDomainGroup.id, CustomDomainGroup.workspace_id)
                .join(CustomDomainAppSetup, CustomDomainAppSetup.group_id == CustomDomainGroup.id)
                .outerjoin(
                    WorkspacePolicy,
                    WorkspacePolicy.workspace_id == CustomDomainGroup.workspace_id,
                )
                .where(
                    CustomDomainGroup.app_id.is_not(None),
                    CustomDomainGroup.verified_at.is_(None),
                    CustomDomainGroup.removed_at.is_(None),
                    CustomDomainGroup.draft_expires_at > _stamp(now),
                    CustomDomainAppSetup.checked_at.is_(None)
                    | (CustomDomainAppSetup.checked_at <= _stamp(now - timedelta(minutes=2))),
                    or_(
                        WorkspacePolicy.workspace_id.is_(None),
                        WorkspacePolicy.custom_domains_enabled == 1,
                    ),
                )
                .order_by(CustomDomainAppSetup.checked_at, CustomDomainGroup.id)
                .limit(12)
            ).all()
            return [_load_group(session, workspace_id, group_id) for group_id, workspace_id in rows]

    def begin_ownership_check(
        self, group: Group, now: datetime, *, manual: bool,
    ) -> bool:
        """Fence draft DNS checks and remember the latest attempt."""
        interval = timedelta(seconds=10) if manual else timedelta(minutes=2)
        with self._db.write() as session:
            current = _load_group(session, group.workspace_id, group.id)
            if (
                current.verified or current.removed or current.revision != group.revision
                or not current.app_id or not _after(current.draft_expires_at, now)
                or _after(current.setup_checked_at, now - interval)
            ):
                return False
            _require_domains_allowed(session, current.workspace_id)
            setup = session.get(CustomDomainAppSetup, group.id)
            if setup is None:
                return False
            setup.checked_at = _stamp(now)
            return True

    def ready_mail_candidates(self, now: datetime) -> list[tuple[str, str, int]]:
        with self._db.read() as session:
            return list(session.execute(
                select(CustomDomain.id, CustomDomainGroup.id, CustomDomainGroup.workspace_id)
                .join(CustomDomainGroup, CustomDomainGroup.id == CustomDomain.group_id)
                .join(CustomDomainAppSetup, CustomDomainAppSetup.group_id == CustomDomainGroup.id)
                .join(App, App.id == CustomDomainGroup.app_id)
                .where(
                    CustomDomain.role == ROLE_PRIMARY,
                    CustomDomainGroup.intent == INTENT_CONNECT,
                    CustomDomainGroup.removed_at.is_(None),
                    CustomDomain.serving_evidence_generation == CustomDomainGroup.generation,
                    CustomDomain.serving_evidence_at > _stamp(now - SERVING_EVIDENCE_TTL),
                    CustomDomain.provider_status == "active",
                    CustomDomain.provider_ssl_status == "active",
                    CustomDomainAppSetup.ready_mail_generation < CustomDomainGroup.generation,
                    App.desired == "running",
                )
                .order_by(CustomDomain.serving_evidence_at, CustomDomain.id)
                .limit(20)
            ).tuples())

    def claim_ready_mail(self, domain_id: str, group: Group, now: datetime) -> str:
        """Reserve a single delivery attempt for the current verified connection."""
        with self._db.write() as session:
            row = session.get(CustomDomainGroup, group.id)
            host = session.get(CustomDomain, domain_id)
            setup = session.get(CustomDomainAppSetup, group.id)
            if (
                row is None or host is None or setup is None or row.removed_at
                or row.intent != INTENT_CONNECT or row.app_id != group.app_id
                or row.generation != group.generation or host.role != ROLE_PRIMARY
                or host.group_id != row.id
                or host.serving_evidence_generation != row.generation
                or not _after(host.serving_evidence_at, now - SERVING_EVIDENCE_TTL)
                or host.provider_status != "active" or host.provider_ssl_status != "active"
                or setup.ready_mail_generation >= row.generation
            ):
                return ""
            try:
                app = _owned_app(session, row.workspace_id, row.actor_id, row.app_id)
                _check_actor_workspace(session, app.creator_id, row.workspace_id)
            except (Conflict, Forbidden):
                return ""
            if app.desired != "running":
                return ""
            setup.ready_mail_generation = row.generation
            return session.get(User, app.creator_id).email

    # -- cleanup -------------------------------------------------------

    def acquire_cleanup(self, params: AcquireCleanup) -> Cleanup:
        if not params.group_id or not params.owner or params.ttl <= timedelta(0):
            raise InvalidArgument("incomplete cleanup request")
        with self._db.write() as session:
            group = session.get(CustomDomainGroup, params.group_id)
            if group is None:
                raise NotFound("custom domain not found")
            if group.removed_at is None or group.cleanup_state != CLEANUP_PENDING:
                raise Conflict("registration is not pending cleanup")
            if (
                _after(group.cleanup_lease_expires_at, params.now)
                and group.cleanup_lease_owner
                and group.cleanup_lease_owner != params.owner
            ):
                raise LeaseHeld("cleanup lease is held")
            expires_at = params.now + params.ttl
            session.execute(
                update(CustomDomainGroup)
                .where(CustomDomainGroup.id == params.group_id)
                .values(
                    cleanup_lease_owner=params.owner,
                    cleanup_lease_expires_at=_stamp(expires_at),
                    updated_at=_stamp(params.now),
                )
            )
            hosts = tuple(_load_hosts(session, params.group_id))
            return Cleanup(
                group_id=params.group_id,
                workspace_id=group.workspace_id,
                generation=group.generation,
                owner=params.owner,
                expires_at=expires_at,
                hostnames=hosts,
            )

    def clear_provider_hostname(
        self, domain_id: str, cleanup: Cleanup, now: datetime
    ) -> None:
        if not domain_id:
            raise InvalidArgument("domain is required")
        with self._db.write() as session:
            _require_cleanup(session, cleanup, now)
            result = session.execute(
                update(CustomDomain)
                .where(
                    CustomDomain.id == domain_id,
                    CustomDomain.group_id == cleanup.group_id,
                )
                .values(
                    provider_hostname_id="",
                    provider_create_state=CREATE_NONE,
                    provider_create_started_at=None,
                    provider_create_generation=0,
                    provider_status="",
                    provider_ssl_status="",
                    provider_error_code="",
                    validation_json="[]",
                    provider_observed_at=None,
                    reconcile_owner="",
                    reconcile_lease_expires_at=None,
                    serving_evidence_at=None,
                    serving_evidence_generation=0,
                    updated_at=_stamp(now),
                )
            )
            if result.rowcount != 1:
                raise NotFound("custom domain not found")

    def finish_cleanup(
        self,
        cleanup: Cleanup,
        success: bool,
        error_code: str,
        next_attempt_at: datetime | None,
        now: datetime,
    ) -> None:
        with self._db.write() as session:
            _require_cleanup(session, cleanup, now)
            if success:
                remaining = session.scalar(
                    select(func.count())
                    .select_from(CustomDomain)
                    .where(
                        CustomDomain.group_id == cleanup.group_id,
                        (CustomDomain.provider_hostname_id != "")
                        | CustomDomain.provider_create_state.in_(
                            (CREATE_ATTEMPTED, CREATE_AMBIGUOUS)
                        ),
                    )
                )
                if remaining:
                    raise Conflict("provider registrations remain")
                _revoke_auth(session, cleanup.group_id)
                _terminal_receipt_group(session, cleanup.group_id, now)
                session.execute(
                    delete(CustomDomainGroup).where(
                        CustomDomainGroup.id == cleanup.group_id
                    )
                )
                return
            session.execute(
                update(CustomDomainGroup)
                .where(CustomDomainGroup.id == cleanup.group_id)
                .values(
                    cleanup_attempts=CustomDomainGroup.cleanup_attempts + 1,
                    cleanup_error_code=_truncate(error_code, 128),
                    cleanup_next_at=(
                        _stamp(next_attempt_at)
                        if next_attempt_at is not None
                        else None
                    ),
                    cleanup_lease_owner="",
                    cleanup_lease_expires_at=None,
                    updated_at=_stamp(now),
                )
            )

    def pending_cleanups(
        self, now: datetime, limit: int
    ) -> list[Cleanup]:
        if limit < 1 or limit > 1000:
            raise InvalidArgument("invalid limit")
        with self._db.read() as session:
            groups = session.execute(
                select(CustomDomainGroup)
                .where(
                    CustomDomainGroup.cleanup_state == CLEANUP_PENDING,
                    CustomDomainGroup.removed_at.is_not(None),
                    (CustomDomainGroup.cleanup_next_at.is_(None))
                    | (CustomDomainGroup.cleanup_next_at <= _stamp(now)),
                )
                .order_by(
                    CustomDomainGroup.cleanup_next_at,
                    CustomDomainGroup.id,
                )
                .limit(limit)
            ).scalars().all()
            return [
                Cleanup(
                    group_id=group.id,
                    workspace_id=group.workspace_id,
                    generation=group.generation,
                    owner=group.cleanup_lease_owner,
                    expires_at=_parse(group.cleanup_lease_expires_at)
                    or now,
                    hostnames=tuple(_load_hosts(session, group.id)),
                )
                for group in groups
            ]


# -- transaction helpers ----------------------------------------------


def _require_domains_allowed(session: Session, workspace_id: int) -> None:
    if not domains_allowed(session, workspace_id):
        raise PolicyDisabled("custom domains are disabled for this workspace")


def _workspace_policy_revision(session: Session, workspace_id: int) -> int:
    revision = session.scalar(
        select(WorkspacePolicy.revision).where(
            WorkspacePolicy.workspace_id == workspace_id
        )
    )
    return int(revision) if revision is not None else 0


def _connected_generation(session: Session, domain) -> int:
    """Return the durable generation that has served this hostname."""
    if isinstance(domain, Domain):
        return domain.connected_generation
    connection = session.get(CustomDomainConnection, domain.id)
    return connection.connected_generation if connection is not None else 0


def _is_connected_binding(session: Session, group, domain) -> bool:
    """Report whether this hostname was activated for its group generation."""
    return (
        group.intent == INTENT_CONNECT
        and group.verified_at is not None
        and group.removed_at is None
        and domain.verified_at is not None
        and _connected_generation(session, domain) == group.generation
        and group.generation > 0
    )


def _serving_state(session: Session, group: CustomDomainGroup, domain: CustomDomain) -> str:
    if not _is_connected_binding(session, group, domain):
        return "pending"
    if domain.serving_evidence_at and domain.serving_evidence_generation == group.generation:
        return "serving"
    return "suspended"


def _clear_serving_evidence(
    session: Session, group: CustomDomainGroup, domain: CustomDomain, now: datetime,
) -> None:
    previous = _serving_state(session, group, domain)
    domain.serving_evidence_at = None
    domain.serving_evidence_generation = 0
    domain.updated_at = _stamp(now)
    if previous == "serving":
        _record_serving_change(session, group, domain, now, previous, "suspended")


def _record_serving_change(
    session: Session, group: CustomDomainGroup, domain: CustomDomain,
    now: datetime, before: str, after: str,
) -> None:
    if before == after:
        return
    for actor_id in (group.verified_by, group.actor_id):
        if actor_id is None:
            continue
        actor = session.get(User, actor_id)
        if actor is not None and actor.workspace_id == group.workspace_id:
            record_history(
                session, group.workspace_id, actor.id, "domain_serving_changed", now,
                detail=f"{domain.hostname}: {before} → {after}",
                source="system", actor_type="system", outcome="completed",
                domain_group_id=group.id, domain_id=domain.id, hostname=domain.hostname,
                app_id=group.app_id, generation=group.generation,
                before={"serving": before}, after={"serving": after},
            )
            return


def _require_work_allowed(session: Session, group, domain) -> None:
    """Fence unfinished work while preserving a previously connected hostname."""
    if _is_connected_binding(session, group, domain):
        return
    _require_domains_allowed(session, group.workspace_id)


def _require_lease_policy(session: Session, group, domain, lease: Lease) -> None:
    """Fence pre-toggle work when the workspace turned hosting off and on."""
    if _is_connected_binding(session, group, domain):
        return
    if not domains_allowed(session, group.workspace_id):
        raise PolicyDisabled("custom domains are disabled for this workspace")
    if lease.policy_revision != _workspace_policy_revision(
        session, group.workspace_id
    ):
        raise PolicyDisabled("hosting policy changed during reconciliation")


def _new_id(prefix: str) -> str:
    return prefix + secrets.token_hex(16)


def _require_control_session(
    session: Session, session_id_hash: str, user_id: int, now: datetime
) -> None:
    if not session_id_hash:
        raise Forbidden("control session is required")
    row = session.get(SessionRow, session_id_hash)
    if (
        row is None
        or row.user_id != user_id
        or row.kind != "app"
        or row.host != ""
        or not is_active(row.expires_at, now)
    ):
        raise Forbidden("control session is not live")


def _check_actor_workspace(
    session: Session, user_id: int, workspace_id: int
) -> None:
    user = session.get(User, user_id)
    if user is None or is_removed(session, user_id):
        raise Forbidden("caller not found")
    if user.workspace_id != workspace_id:
        raise Forbidden("caller belongs to another workspace")


def _require_personal_owner(
    session: Session, workspace_id: int, actor_id: int
) -> None:
    workspace = session.get(Workspace, workspace_id)
    if workspace is None:
        raise NotFound("workspace not found")
    if workspace.kind != "personal" or not workspace.owner_email:
        raise Forbidden("workspace has no personal owner")
    owner = session.scalar(
        select(User).where(
            User.email == workspace.owner_email,
            User.workspace_id == workspace.id,
        )
    )
    if owner is None or owner.id != actor_id:
        raise Forbidden("caller is not the workspace owner")


def _require_owner(
    session: Session,
    workspace_id: int,
    actor_id: int,
    session_id_hash: str,
    now: datetime,
) -> None:
    _require_control_session(session, session_id_hash, actor_id, now)
    _require_personal_owner(session, workspace_id, actor_id)


def _require_creator(
    session: Session,
    workspace_id: int,
    actor_id: int,
    session_id_hash: str,
    now: datetime,
) -> None:
    _require_control_session(session, session_id_hash, actor_id, now)
    _check_actor_workspace(session, actor_id, workspace_id)


def _require_group_owner(
    session: Session, group: Group, actor_id: int, session_id_hash: str, now: datetime,
) -> None:
    if group.setup is None:
        _require_owner(session, group.workspace_id, actor_id, session_id_hash, now)
    else:
        _require_creator(session, group.workspace_id, actor_id, session_id_hash, now)
        if group.actor_id != actor_id:
            raise Forbidden("caller did not start setup")


def _owned_app(session: Session, workspace_id: int, actor_id: int, app_id: str) -> App:
    app = session.get(App, app_id)
    if app is None or app.workspace_id != workspace_id or app.creator_id != actor_id:
        raise Forbidden("app does not belong to the caller")
    if not _app_meta(app).exists:
        raise Conflict("app is deleted or deleting")
    return app


def _app_group(
    session: Session, workspace_id: int, app_id: str, now: datetime,
) -> Group | None:
    group_id = session.scalar(
        select(CustomDomainGroup.id)
        .outerjoin(CustomDomainAppSetup, CustomDomainAppSetup.group_id == CustomDomainGroup.id)
        .where(
            CustomDomainGroup.workspace_id == workspace_id,
            CustomDomainGroup.app_id == app_id,
            CustomDomainGroup.removed_at.is_(None),
            (CustomDomainGroup.intent != INTENT_NONE)
            | (
                CustomDomainAppSetup.group_id.is_not(None)
                & (
                    CustomDomainGroup.verified_at.is_not(None)
                    | (CustomDomainGroup.draft_expires_at > _stamp(now))
                )
            ),
        )
        .order_by((CustomDomainGroup.intent != INTENT_NONE).desc(), CustomDomainGroup.id)
        .limit(1)
    )
    return _load_group(session, workspace_id, group_id) if group_id else None


def _load_hosts(session: Session, group_id: str) -> list[Domain]:
    rows = session.execute(
        select(CustomDomain)
        .where(CustomDomain.group_id == group_id)
        .order_by(CustomDomain.role.desc(), CustomDomain.id)
    ).scalars().all()
    connections = dict(
        session.execute(
            select(
                CustomDomainConnection.domain_id,
                CustomDomainConnection.connected_generation,
            ).where(CustomDomainConnection.domain_id.in_([row.id for row in rows]))
        ).all()
    ) if rows else {}
    return [
        _domain_from_row(row, connections.get(row.id, 0)) for row in rows
    ]


def _group_detail(group: Group) -> str:
    hostnames = ", ".join(host.hostname for host in group.hostnames)
    return f"{group.id}; {hostnames}" if hostnames else group.id


def _load_group(
    session: Session, workspace_id: int, group_id: str
) -> Group:
    row = session.execute(
        select(CustomDomainGroup).where(
            CustomDomainGroup.id == group_id,
            CustomDomainGroup.workspace_id == workspace_id,
        )
    ).scalar_one_or_none()
    if row is None:
        raise NotFound("custom domain not found")
    return _group_from_row(
        row, _load_hosts(session, group_id), session.get(CustomDomainAppSetup, group_id),
    )


def _insert_host(
    session: Session,
    domain_id: str,
    group_id: str,
    workspace_id: int,
    hostname: str,
    role: str,
    created: str,
) -> None:
    session.add(
        CustomDomain(
            id=domain_id,
            group_id=group_id,
            workspace_id=workspace_id,
            hostname=hostname,
            role=role,
            verified_at=None,
            verified_by=None,
            provider_hostname_id="",
            provider_create_state=CREATE_NONE,
            provider_create_started_at=None,
            provider_create_generation=0,
            provider_status="",
            provider_ssl_status="",
            provider_error_code="",
            validation_json="[]",
            provider_observed_at=None,
            reconcile_owner="",
            reconcile_lease_expires_at=None,
            reconcile_next_at=None,
            reconcile_attempts=0,
            reconcile_error_code="",
            serving_evidence_at=None,
            serving_evidence_generation=0,
            created_at=created,
            updated_at=created,
        )
    )
    try:
        session.flush()
    except IntegrityError as exc:
        raise Conflict("hostname already registered") from exc


def _insert_receipt(
    session: Session,
    workspace_id: int,
    actor_id: int,
    request_id: str,
    fingerprint: str,
    group_id: str,
    now: datetime,
) -> None:
    session.add(
        CustomDomainAddReceipt(
            workspace_id=workspace_id,
            actor_id=actor_id,
            request_id=request_id,
            fingerprint=fingerprint,
            group_id=group_id,
            terminal_at=None,
            created_at=_stamp(now),
        )
    )
    session.flush()


def _terminal_receipt_group(
    session: Session, group_id: str, now: datetime
) -> None:
    session.execute(
        update(CustomDomainAddReceipt)
        .where(CustomDomainAddReceipt.group_id == group_id)
        .values(
            group_id=None,
            terminal_at=func.coalesce(
                CustomDomainAddReceipt.terminal_at, _stamp(now)
            ),
        )
    )


def _expire_drafts(
    session: Session, workspace_id: int, now: datetime
) -> None:
    expired = (
        select(CustomDomainGroup.id)
        .where(
            CustomDomainGroup.workspace_id == workspace_id,
            CustomDomainGroup.verified_at.is_(None),
            CustomDomainGroup.draft_expires_at <= _stamp(now),
        )
        .scalar_subquery()
    )
    session.execute(
        update(CustomDomainAddReceipt)
        .where(CustomDomainAddReceipt.group_id.in_(expired))
        .values(
            group_id=None,
            terminal_at=func.coalesce(
                CustomDomainAddReceipt.terminal_at, _stamp(now)
            ),
        )
    )
    session.execute(
        delete(CustomDomainGroup).where(
            CustomDomainGroup.workspace_id == workspace_id,
            CustomDomainGroup.verified_at.is_(None),
            CustomDomainGroup.draft_expires_at <= _stamp(now),
        )
    )


def _find_reusable(
    session: Session,
    workspace_id: int,
    actor_id: int,
    hostname: str,
    include_www: bool,
    now: datetime,
) -> Group | None:
    group_id = session.execute(
        select(CustomDomainGroup.id)
        .join(CustomDomain, CustomDomain.group_id == CustomDomainGroup.id)
        .where(
            CustomDomain.role == ROLE_PRIMARY,
            CustomDomainGroup.workspace_id == workspace_id,
            CustomDomainGroup.actor_id == actor_id,
            CustomDomainGroup.removed_at.is_(None),
            CustomDomain.hostname == hostname,
        )
        .order_by(
            CustomDomainGroup.created_at.desc(), CustomDomainGroup.id
        )
        .limit(1)
    ).scalar_one_or_none()
    if group_id is None:
        return None
    group = _load_group(session, workspace_id, group_id)
    if group.removed or (
        not group.verified and not _after(group.draft_expires_at, now)
    ):
        return None
    has_www = group.hostname(ROLE_WWW) is not None
    if has_www != include_www:
        return None
    return group


def _require_lease(
    session: Session, lease: Lease, now: datetime,
) -> tuple[CustomDomain, CustomDomainGroup]:
    row = session.execute(
        select(CustomDomain, CustomDomainGroup)
        .join(
            CustomDomainGroup,
            CustomDomainGroup.id == CustomDomain.group_id,
        )
        .where(CustomDomain.id == lease.domain_id)
    ).one_or_none()
    if row is None:
        raise NotFound("custom domain not found")
    domain, group = row
    if (
        domain.reconcile_owner != lease.owner
        or not _after(domain.reconcile_lease_expires_at, now)
        or group.generation != lease.generation
    ):
        raise Stale("provider lease is stale")
    return domain, group


def _require_cleanup(session: Session, cleanup: Cleanup, now: datetime) -> None:
    group = session.get(CustomDomainGroup, cleanup.group_id)
    if group is None:
        raise NotFound("custom domain not found")
    if (
        group.cleanup_state != CLEANUP_PENDING
        or group.cleanup_lease_owner != cleanup.owner
        or not _after(group.cleanup_lease_expires_at, now)
    ):
        raise Stale("cleanup lease is stale")


def _require_live_binding(
    session: Session,
    domain: CustomDomain,
    group: CustomDomainGroup,
    app_id: str,
    generation: int,
) -> None:
    if domain.verified_at is None or group.verified_at is None:
        raise NotVerified("binding is not verified")
    if group.removed_at is not None:
        raise Conflict("registration was removed")
    if (
        group.intent != INTENT_CONNECT
        or group.generation != generation
        or group.app_id != app_id
        or not app_id
    ):
        raise Stale("binding generation changed")
    app = session.get(App, app_id)
    if (
        app is None
        or app.workspace_id != group.workspace_id
        or app.deleted_at is not None
    ):
        raise Conflict("bound app is unavailable")


def _revoke_auth(session: Session, group_id: str) -> None:
    session_ids = select(CustomDomainSession.session_id).where(
        CustomDomainSession.group_id == group_id
    )
    session.execute(
        delete(SessionRow).where(SessionRow.id.in_(session_ids))
    )
    code_hashes = select(CustomDomainHandoffCode.code_hash).where(
        CustomDomainHandoffCode.group_id == group_id
    )
    session.execute(
        delete(HandoffCode).where(HandoffCode.code_hash.in_(code_hashes))
    )
    session.execute(
        delete(CustomDomainProbe).where(
            CustomDomainProbe.group_id == group_id
        )
    )


def _probe_hash(nonce: str) -> str:
    return hashlib.sha256(nonce.encode()).hexdigest()


def _upsert_probe(
    session: Session,
    hostname: str,
    domain_id: str,
    group_id: str,
    app_id: str,
    generation: int,
    nonce_hash: str,
    expires_at: str,
    created_at: str,
) -> None:
    row = session.get(CustomDomainProbe, hostname)
    if row is None:
        session.add(
            CustomDomainProbe(
                hostname=hostname,
                domain_id=domain_id,
                group_id=group_id,
                app_id=app_id,
                generation=generation,
                nonce_hash=nonce_hash,
                expires_at=expires_at,
                created_at=created_at,
            )
        )
        return
    row.domain_id = domain_id
    row.group_id = group_id
    row.app_id = app_id
    row.generation = generation
    row.nonce_hash = nonce_hash
    row.expires_at = expires_at
    row.created_at = created_at
