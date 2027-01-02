"""Template data and formatting rules for the dashboard and public pages."""

import hashlib
import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlencode, urlsplit

from ..identity.credentials import stamp
from .chrome import Alternate, LanguageLink, PageChrome
from .homepage import (
    FAQQuestion,
    HomepageDemo,
    homepage_en_chrome,
    homepage_ja_chrome,
)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def dashboard_time(value: datetime | None) -> str:
    """Show the numeric date and UTC time to the minute."""
    if value is None:
        return ""
    return _utc(value).strftime("%Y-%m-%d %H:%M UTC")


def day_time(value: datetime | None) -> str:
    """Show the date with an abbreviated month and the UTC time."""
    if value is None:
        return ""
    return _utc(value).strftime("%d %b %Y · %H:%M UTC")


def request_timestamp(value: datetime | None) -> str:
    """Encode the request time for replay, leaving an absent time blank."""
    return stamp(_utc(value)) if value is not None else ""


def domain_time(value: datetime | None) -> str:
    """Format a domain check time, rendering a missing time as empty."""
    if value is None or value == datetime.min:
        return ""
    return day_time(value)


def sign_in_continuation(return_to: str) -> str:
    """Build a sign-in URL for a validated continuation."""
    if not return_to:
        return "/login"
    return "/login?" + urlencode({"return_to": return_to})


def signup_continuation(return_to: str) -> str:
    """Build a signup URL for a validated continuation."""
    if not return_to:
        return "/signup"
    return "/signup?" + urlencode({"return_to": return_to})


def password_reset_continuation(return_to: str) -> str:
    """Keep a validated continuation on the reset form."""
    if not return_to:
        return "/password-reset"
    return "/password-reset?" + urlencode({"return_to": return_to})


@dataclass(slots=True)
class SignInData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    email: str = ""
    error: str = ""
    notice: str = ""
    return_to: str = ""
    workspace_not_registered: bool = False
    connector: bool = False
    signup_enabled: bool = True

    @property
    def signup_url(self) -> str:
        return signup_continuation(self.return_to)

    @property
    def forgot_password_url(self) -> str:
        return password_reset_continuation(self.return_to)


@dataclass(slots=True)
class PasswordResetData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    email: str = ""
    return_to: str = ""
    error: str = ""
    sent: bool = False

    @property
    def sign_in_url(self) -> str:
        return sign_in_continuation(self.return_to)

    @property
    def restart_url(self) -> str:
        return password_reset_continuation(self.return_to)


@dataclass(slots=True)
class PasswordResetLinkData:
    chrome: PageChrome = field(default_factory=PageChrome)
    state: str = ""
    token: str = ""
    csrf_token: str = ""
    email: str = ""
    return_to: str = ""
    error: str = ""
    reconnect: bool = False

    @property
    def sign_in_url(self) -> str:
        return sign_in_continuation(self.return_to)

    @property
    def restart_url(self) -> str:
        return password_reset_continuation(self.return_to)


@dataclass(slots=True)
class SignupStartData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    email: str = ""
    return_to: str = ""
    error: str = ""
    notice: str = ""
    connector: bool = False

    @property
    def sign_in_url(self) -> str:
        return sign_in_continuation(self.return_to)


@dataclass(slots=True)
class SignupCheckEmailData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    email: str = ""
    return_to: str = ""
    error: str = ""
    notice: str = ""
    connector: bool = False

    @property
    def restart_url(self) -> str:
        return signup_continuation(self.return_to)

    @property
    def sign_in_url(self) -> str:
        return sign_in_continuation(self.return_to)


@dataclass(slots=True)
class SignupLinkData:
    chrome: PageChrome = field(default_factory=PageChrome)
    state: str = ""
    email: str = ""
    token: str = ""
    csrf_token: str = ""
    return_to: str = ""

    @property
    def restart_url(self) -> str:
        return signup_continuation(self.return_to)

    @property
    def sign_in_url(self) -> str:
        return sign_in_continuation(self.return_to)


@dataclass(frozen=True, slots=True)
class SignupInvitationNotice:
    """A pending invitation shown without exposing its token."""

    workspace_name: str
    workspace_kind: str = ""
    expires_at: datetime | None = None

    @property
    def expires(self) -> str:
        return day_time(self.expires_at)


@dataclass(slots=True)
class SignupSetupData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    email: str = ""
    name: str = ""
    return_to: str = ""
    invitations: list[SignupInvitationNotice] = field(default_factory=list)
    has_approval: bool = False
    approval_name: str = ""
    error: str = ""
    notice: str = ""

    @property
    def sign_in_url(self) -> str:
        return sign_in_continuation(self.return_to)


@dataclass(slots=True)
class SignupErrorData:
    chrome: PageChrome = field(default_factory=PageChrome)
    message: str = ""
    return_to: str = ""

    @property
    def restart_url(self) -> str:
        return signup_continuation(self.return_to)

    @property
    def sign_in_url(self) -> str:
        return sign_in_continuation(self.return_to)


@dataclass(slots=True)
class InviteData:
    chrome: PageChrome = field(default_factory=PageChrome)
    email: str = ""
    token: str = ""
    csrf_token: str = ""
    error: str = ""
    notice: str = ""
    state: str = "form"
    locked_email: bool = False
    unavailable: bool = False
    workspace_name: str = ""
    owner_email: str = ""
    personal: bool = False


@dataclass(slots=True)
class ConnectData:
    chrome: PageChrome = field(default_factory=PageChrome)
    mcp_url: str = ""
    server_hostname: str = ""
    tool: str = ""
    signup_enabled: bool = True


@dataclass(slots=True)
class ConnectionRecoveryData:
    chrome: PageChrome = field(default_factory=PageChrome)
    title: str = ""
    message: str = ""
    csrf_token: str = ""
    can_sign_out: bool = False


@dataclass(slots=True)
class ConsentData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    request_id: str = ""
    client_name: str = ""
    client_origin: str = ""
    workspace_name: str = ""
    email: str = ""
    scope_label: str = ""
    scope_note: str = ""

    @property
    def local_client(self) -> bool:
        origin = self.client_origin.strip()
        if not origin or origin == "unknown":
            return False
        parsed = urlsplit(origin)
        if parsed.hostname:
            origin = parsed.hostname
        elif parsed.netloc:
            origin = parsed.netloc
        host = origin.strip("[]")
        if host.casefold() == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    @property
    def web_client(self) -> bool:
        origin = self.client_origin.strip()
        return bool(origin) and origin != "unknown" and not self.local_client


@dataclass(slots=True)
class CheckEmailData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    email: str = ""
    return_to: str = ""
    can_resend: bool = False
    error: str = ""
    notice: str = ""
    connector: bool = False


@dataclass(slots=True)
class LinkPageData:
    chrome: PageChrome = field(default_factory=PageChrome)
    state: str = ""
    email: str = ""
    token: str = ""
    csrf_token: str = ""


@dataclass(slots=True)
class AppView:
    """One app card on the dashboard."""

    name: str = ""
    url: str = ""
    creator_email: str = ""
    status: str = ""
    updated_at: datetime | None = None
    available: bool = False
    native_url: str = ""
    id: str = ""
    control_revision: int = 0
    can_manage: bool = False
    busy: bool = False
    can_start: bool = False
    can_stop: bool = False
    can_delete: bool = False
    message: str = ""
    source_version: int = 0
    active_version: int = 0
    team_editing: bool = False
    can_edit: bool = False
    can_change_team_editing: bool = False
    request_id: str = ""
    request_created_at: datetime | None = None
    public: bool = False
    can_change_visibility: bool = False

    @property
    def updated(self) -> str:
        return dashboard_time(self.updated_at)

    @property
    def updated_iso(self) -> str:
        """Render the machine-readable update time for the details row."""
        if self.updated_at is None:
            return ""
        return _utc(self.updated_at).strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def open_url(self) -> str:
        return self.url

    @property
    def has_custom_domain(self) -> bool:
        return bool(self.native_url) and self.native_url != self.url

    @property
    def native_address(self) -> str:
        return self.native_url or self.url

    @property
    def request_created(self) -> str:
        return request_timestamp(self.request_created_at)

    def action_request_id(self, action: str) -> str:
        digest = hashlib.sha256(f"{self.request_id}|{action}".encode()).hexdigest()
        return digest


@dataclass(slots=True)
class WorkspaceQuota:
    """Workspace plan and whole-workspace app usage."""

    plan: str = ""
    limit: int = 0
    used: int = 0
    remaining: int = 0
    at_limit: bool = False
    over_limit: bool = False
    deletion_pending: bool = False
    message: str = ""

    @property
    def plan_label(self) -> str:
        if self.plan == "free":
            return "Free plan"
        return self.plan

    @property
    def usage_label(self) -> str:
        return f"{self.used} of {self.limit} apps used"


@dataclass(slots=True)
class HomeData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    email: str = ""
    workspace_name: str = ""
    created_workspace: bool = False
    mcp_url: str = ""
    apps: list[AppView] = field(default_factory=list)
    message: str = ""
    message_kind: str = ""
    is_admin: bool = False
    personal: bool = False
    quota: WorkspaceQuota | None = None
    quota_unavailable: bool = False

    @property
    def has_deployments(self) -> bool:
        return any(app.available for app in self.apps)


@dataclass(slots=True)
class ActivityFilter:
    app: str = ""
    event: str = ""
    status: str = ""
    from_: str = ""
    to: str = ""

    @property
    def from_value(self) -> str:
        return self.from_


@dataclass(slots=True)
class ActivityView:
    time: str = ""
    actor: str = ""
    app: str = ""
    auth: str = ""
    method: str = ""
    path: str = ""
    status: str = ""
    duration: str = ""
    detail: str = ""
    visibility: bool = False


@dataclass(slots=True)
class ActivityData:
    chrome: PageChrome = field(default_factory=PageChrome)
    email: str = ""
    workspace_name: str = ""
    rows: list[ActivityView] = field(default_factory=list)
    filter: ActivityFilter = field(default_factory=ActivityFilter)
    older_url: str = ""
    empty: bool = False


@dataclass(frozen=True, slots=True)
class WorkspaceMember:
    email: str = ""
    pending: bool = False
    created_at: datetime | None = None
    expires_at: datetime | None = None
    label: str = ""
    inviter_id: int = 0

    @property
    def created(self) -> str:
        return day_time(self.created_at)

    @property
    def expires(self) -> str:
        return day_time(self.expires_at)


@dataclass(slots=True)
class WorkspaceMembersData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    workspace_name: str = ""
    personal: bool = False
    is_owner: bool = False
    viewer_id: int = 0
    members: list[WorkspaceMember] = field(default_factory=list)
    member_count: int = 0
    pending_count: int = 0
    has_pending_invitations: bool = False
    limit: int = 0
    remaining: int = 0
    at_limit: bool = False
    notice: str = ""
    error: str = ""
    invite_email: str = ""
    after: str = ""
    next_after: str = ""
    scope: str = "standard"
    join_mode: str = "email"
    admitted_domain: str = ""

    @property
    def can_invite(self) -> bool:
        return self.scope != "operator"

    @property
    def capacity(self) -> str:
        return f"Members {self.member_count + self.pending_count} of {self.limit} used"


@dataclass(slots=True)
class DeleteConfirmData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    app_id: str = ""
    name: str = ""
    revision: int = 0
    request_id: str = ""
    request_created_at: datetime | None = None

    @property
    def request_created(self) -> str:
        return request_timestamp(self.request_created_at)


@dataclass(slots=True)
class RevisionView:
    version: int = 0
    commit: str = ""
    author_email: str = ""
    created_at: datetime | None = None
    summary: str = ""
    is_current: bool = False
    is_active: bool = False
    restored_from_version: int = 0

    @property
    def created(self) -> str:
        return dashboard_time(self.created_at)

    @property
    def created_iso(self) -> str:
        if self.created_at is None:
            return ""
        return _utc(self.created_at).strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def short_commit(self) -> str:
        return self.commit[:12]

    @property
    def restored(self) -> bool:
        return self.restored_from_version > 0


@dataclass(slots=True)
class RestoreConfirmData:
    version: int = 0
    base_version: int = 0
    request_id: str = ""
    request_created_at: datetime | None = None

    @property
    def request_created(self) -> str:
        return request_timestamp(self.request_created_at)


@dataclass(slots=True)
class HistoryData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    app_id: str = ""
    name: str = ""
    app_url: str = ""
    source_version: int = 0
    active_version: int = 0
    available: bool = False
    team_editing: bool = False
    can_edit: bool = False
    can_change_team_editing: bool = False
    control_revision: int = 0
    busy: bool = False
    revisions: list[RevisionView] = field(default_factory=list)
    next_before_version: int = 0
    older_url: str = ""
    empty: bool = False
    message: str = ""
    restore: RestoreConfirmData | None = None


@dataclass(slots=True)
class NotAllowedData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    site_workspace: str = ""
    user_email: str = ""


@dataclass(slots=True)
class ErrorData:
    chrome: PageChrome = field(default_factory=PageChrome)
    message: str = ""
    home_url: str = ""


@dataclass(slots=True)
class SiteNotFoundData:
    chrome: PageChrome = field(default_factory=PageChrome)
    home_url: str = ""


@dataclass(slots=True)
class HomepageData:
    """Backs both localized homepages.

    The renderer fills static content the caller leaves unset.
    """

    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    signed_in: bool = False
    signup_enabled: bool = True
    faq: list[FAQQuestion] = field(default_factory=list)
    faq_json: str = ""
    demo: HomepageDemo | None = None


# --- Custom domains -------------------------------------------------------

DOMAIN_STATUS_DRAFT = "draft"
DOMAIN_STATUS_VERIFIED = "verified"
DOMAIN_STATUS_PREPARING = "preparing"
DOMAIN_STATUS_READY = "ready"
DOMAIN_STATUS_WAITING = "waiting"
DOMAIN_STATUS_CONNECTING = "connecting"
DOMAIN_STATUS_CONNECTED = "connected"
DOMAIN_STATUS_ATTENTION = "attention"
DOMAIN_STATUS_DISCONNECTING = "disconnecting"

DOMAIN_CHECK_UNKNOWN = "unknown"
DOMAIN_CHECK_PENDING = "pending"
DOMAIN_CHECK_PASSED = "passed"
DOMAIN_CHECK_FAILED = "failed"

DOMAIN_STAGE_OWNERSHIP = 1
DOMAIN_STAGE_POINT = 2
DOMAIN_STAGE_LIVE = 3


def domain_status_label(status: str) -> str:
    """Map a derived domain status code to customer-facing text."""
    return {
        DOMAIN_STATUS_DRAFT: "Verify ownership",
        DOMAIN_STATUS_VERIFIED: "Ownership verified",
        DOMAIN_STATUS_PREPARING: "Preparing HTTPS",
        DOMAIN_STATUS_READY: "Ready to connect",
        DOMAIN_STATUS_WAITING: "Waiting for DNS",
        DOMAIN_STATUS_CONNECTING: "Connecting",
        DOMAIN_STATUS_CONNECTED: "Connected",
        DOMAIN_STATUS_ATTENTION: "Needs attention",
        DOMAIN_STATUS_DISCONNECTING: "Disconnecting",
    }.get(status, "Setup in progress")


@dataclass(frozen=True, slots=True)
class DomainHostView:
    """One explicit hostname in a domain registration."""

    name: str = ""
    role: str = ""
    status: str = ""
    https: bool = False
    passed: bool = False
    last_checked: datetime | None = None

    @property
    def checked(self) -> str:
        return domain_time(self.last_checked)

    @property
    def primary(self) -> bool:
        return self.role == "primary"

    @property
    def www(self) -> bool:
        return self.role == "redirect"

    @property
    def role_label(self) -> str:
        return "www redirect" if self.www else "Primary hostname"

    @property
    def status_label(self) -> str:
        if self.passed:
            return "Ready"
        if self.https:
            return "HTTPS ready"
        return {
            DOMAIN_STATUS_CONNECTED: "Connected",
            DOMAIN_STATUS_CONNECTING: "Connecting",
            DOMAIN_STATUS_WAITING: "Waiting for DNS",
            DOMAIN_STATUS_ATTENTION: "Needs attention",
            DOMAIN_STATUS_DISCONNECTING: "Disconnecting",
        }.get(self.status, "Not ready")


@dataclass(frozen=True, slots=True)
class DomainCheckView:
    """One observed check with safe customer-facing detail."""

    state: str = ""
    last_checked: datetime | None = None
    detail: str = ""

    @property
    def passed(self) -> bool:
        return self.state == DOMAIN_CHECK_PASSED

    @property
    def pending(self) -> bool:
        return self.state == DOMAIN_CHECK_PENDING

    @property
    def failed(self) -> bool:
        return self.state == DOMAIN_CHECK_FAILED

    @property
    def label(self) -> str:
        return {
            DOMAIN_CHECK_PASSED: "Passed",
            DOMAIN_CHECK_PENDING: "Waiting",
            DOMAIN_CHECK_FAILED: "Needs attention",
        }.get(self.state, "Not checked yet")

    @property
    def when(self) -> str:
        return domain_time(self.last_checked)


@dataclass(frozen=True, slots=True)
class DNSRecordView:
    """One copyable DNS instruction."""

    purpose: str = ""
    type: str = ""
    name: str = ""
    full_name: str = ""
    value: str = ""
    ttl: str = ""
    proxy: str = ""
    note: str = ""
    passed: bool = False
    status: str = ""

    @property
    def has_proxy(self) -> bool:
        return bool(self.proxy)


@dataclass(frozen=True, slots=True)
class DNSRecordGroup:
    """One labeled set of DNS instructions."""

    key: str = ""
    title: str = ""
    intro: str = ""
    records: tuple[DNSRecordView, ...] = ()
    routing: bool = False
    completed: bool = False

    @property
    def has_proxy(self) -> bool:
        return any(record.has_proxy for record in self.records)


@dataclass(frozen=True, slots=True)
class DomainAppView:
    """An app that can serve, or does serve, a hostname."""

    id: str = ""
    name: str = ""
    url: str = ""
    creator_email: str = ""
    public: bool = False
    available: bool = False
    created_by_me: bool = False

    @property
    def access_label(self) -> str:
        if self.public:
            return "Public — anyone can open this app."
        return "Private — workspace members must sign in through Easley."

    @property
    def availability_label(self) -> str:
        return "Available" if self.available else "Unavailable"


@dataclass(frozen=True, slots=True)
class DomainSummaryView:
    """One row on the workspace domain list."""

    id: str = ""
    primary: str = ""
    hosts: tuple[DomainHostView, ...] = ()
    status: str = ""
    app_name: str = ""
    app_public: bool = False
    app_available: bool = False
    attention: str = ""
    last_checked: datetime | None = None

    @property
    def href(self) -> str:
        return "/workspace/domains/" + self.id

    @property
    def status_label(self) -> str:
        return domain_status_label(self.status)

    @property
    def is_connected(self) -> bool:
        return self.status == DOMAIN_STATUS_CONNECTED

    @property
    def is_disconnecting(self) -> bool:
        return self.status == DOMAIN_STATUS_DISCONNECTING

    @property
    def needs_attention(self) -> bool:
        return self.status == DOMAIN_STATUS_ATTENTION

    @property
    def checked(self) -> str:
        return domain_time(self.last_checked)

    @property
    def host_label(self) -> str:
        names = [host.name for host in self.hosts]
        if len(names) > 1:
            return " and ".join(names)
        if self.primary:
            return self.primary
        if names:
            return names[0]
        return ""


@dataclass(slots=True)
class DomainsListData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    workspace_name: str = ""
    personal: bool = False
    is_owner: bool = False
    provisioning_available: bool = False
    workspace_allowed: bool = True
    domains: list[DomainSummaryView] = field(default_factory=list)
    limit: int = 0
    used: int = 0
    at_limit: bool = False
    add_name: str = ""
    add_provider: str = ""
    add_www: bool = False
    notice: str = ""
    error: str = ""
    load_failed: bool = False
    request_id: str = ""

    @property
    def can_add(self) -> bool:
        return (
            self.personal
            and self.is_owner
            and not self.at_limit
            and self.workspace_allowed
        )

    @property
    def usage_label(self) -> str:
        return f"{self.used} of {self.limit} hostnames used"


@dataclass(frozen=True, slots=True)
class DomainActionConfirm:
    primary: str = ""
    app_name: str = ""


DOMAIN_PROVIDER_LABELS = {
    "cloudflare": "Cloudflare",
    "godaddy": "GoDaddy",
    "porkbun": "Porkbun",
    "other": "Another DNS provider",
    "unsure": "I’m not sure",
}


@dataclass(slots=True)
class AppDomainStartData:
    chrome: PageChrome = field(default_factory=PageChrome)
    workspace_name: str = ""
    csrf_token: str = ""
    request_id: str = ""
    app: DomainAppView = field(default_factory=DomainAppView)
    hostname: str = ""
    zone: str = ""
    provider: str = "unsure"
    provider_choice: str = "auto"
    detected_provider: str = ""
    routing_state: str = "unknown"
    error: str = ""
    contact_support: bool = False
    provisioning_available: bool = False
    workspace_allowed: bool = True
    provider_labels = DOMAIN_PROVIDER_LABELS

    @property
    def href(self) -> str:
        return f"/apps/{self.app.id}/domains/add"

    @property
    def needs_subdomain(self) -> bool:
        return self.provider == "godaddy" and self.zone == self.hostname and bool(self.zone)


@dataclass(slots=True)
class DomainDetailData:
    """Backs one domain's setup and connection page.

    Provider identifiers, account details and raw diagnostics never reach this
    type.
    """

    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    workspace_name: str = ""
    personal: bool = False
    is_owner: bool = False
    provisioning_available: bool = False
    workspace_allowed: bool = True
    paused: bool = False
    connection_requested: bool = False
    removing: bool = False
    progress_version: str = ""
    id: str = ""
    primary: str = ""
    hosts: tuple[DomainHostView, ...] = ()
    status: str = ""
    revision: int = 0
    dns_provider: str = ""
    attention: str = ""
    notice: str = ""
    error: str = ""
    last_checked: datetime | None = None
    primary_is_root: bool = False
    can_set_dns_provider: bool = False
    ownership: DomainCheckView = field(default_factory=DomainCheckView)
    https: DomainCheckView = field(default_factory=DomainCheckView)
    routing: DomainCheckView = field(default_factory=DomainCheckView)
    provider: DomainCheckView = field(default_factory=DomainCheckView)
    app: DomainAppView | None = None
    eligible_apps: tuple[DomainAppView, ...] = ()
    can_select_app: bool = False
    can_prepare_now: bool = False
    can_connect_now: bool = False
    can_verify_now: bool = False
    can_disconnect: bool = False
    can_remove: bool = False
    can_check: bool = False
    www_requested: bool = False
    provider_records: tuple[DNSRecordView, ...] = ()
    ownership_records: tuple[DNSRecordView, ...] = ()
    https_records: tuple[DNSRecordView, ...] = ()
    routing_records: tuple[DNSRecordView, ...] = ()
    disconnect_confirm: DomainActionConfirm | None = None
    remove_confirm: DomainActionConfirm | None = None
    app_first: bool = False
    setup_expired: bool = False
    hostname_claimed: bool = False
    routing_state: str = ""
    previous_cname: str = ""
    dns_zone: str = ""
    provider_labels = DOMAIN_PROVIDER_LABELS

    @property
    def href(self) -> str:
        return "/workspace/domains/" + self.id

    @property
    def status_label(self) -> str:
        return domain_status_label(self.status)

    @property
    def is_draft(self) -> bool:
        return self.status == DOMAIN_STATUS_DRAFT

    @property
    def is_verified(self) -> bool:
        return self.status == DOMAIN_STATUS_VERIFIED and self.app is None

    @property
    def is_preparing(self) -> bool:
        return self.status == DOMAIN_STATUS_PREPARING

    @property
    def is_ready(self) -> bool:
        return self.status == DOMAIN_STATUS_READY

    @property
    def is_waiting(self) -> bool:
        return self.status == DOMAIN_STATUS_WAITING

    @property
    def is_connecting(self) -> bool:
        return self.status == DOMAIN_STATUS_CONNECTING

    @property
    def is_connected(self) -> bool:
        return self.status == DOMAIN_STATUS_CONNECTED

    @property
    def is_disconnecting(self) -> bool:
        return self.removing or self.status == DOMAIN_STATUS_DISCONNECTING

    @property
    def needs_attention(self) -> bool:
        return self.status == DOMAIN_STATUS_ATTENTION

    @property
    def stage(self) -> int:
        if self.is_disconnecting:
            return DOMAIN_STAGE_LIVE
        if not self.ownership.passed:
            return DOMAIN_STAGE_OWNERSHIP
        if self.is_connected:
            return DOMAIN_STAGE_LIVE
        return DOMAIN_STAGE_POINT

    def stage_complete(self, stage: int) -> bool:
        return stage < self.stage

    def stage_current(self, stage: int) -> bool:
        return stage == self.stage

    @property
    def has_multiple_hosts(self) -> bool:
        return len(self.hosts) > 1

    @property
    def host_list_label(self) -> str:
        names = [host.name for host in self.hosts]
        if not names:
            return self.primary
        if len(names) == 1:
            return names[0]
        return ", ".join(names[:-1]) + " and " + names[-1]

    @property
    def awaiting_connection(self) -> bool:
        return (
            self.connection_requested
            and not self.is_connected
            and not self.is_disconnecting
        )

    @property
    def auto_progress(self) -> bool:
        return (
            self.provisioning_available
            and (not self.is_draft or (self.app_first and not self.setup_expired))
            and not self.is_verified
            and self.disconnect_confirm is None
            and self.remove_confirm is None
            and not self.error
        )

    @property
    def has_app(self) -> bool:
        return self.app is not None

    @property
    def app_unavailable(self) -> bool:
        return self.app is not None and not self.app.available

    @property
    def can_prepare(self) -> bool:
        return self.can_prepare_now and self.can_select_app and bool(self.eligible_apps)

    @property
    def can_request_connection(self) -> bool:
        return self.can_connect_now

    @property
    def can_check_connection(self) -> bool:
        return self.can_check and (
            self.awaiting_connection or self.is_connected or self.needs_attention
        )

    @property
    def custom_url(self) -> str:
        return "https://" + self.primary if self.is_connected else ""

    @property
    def native_url(self) -> str:
        return self.app.url if self.app is not None else ""

    @property
    def checked(self) -> str:
        return domain_time(self.last_checked)

    @property
    def disconnect_label(self) -> str:
        if self.awaiting_connection:
            return "Cancel connection"
        return "Disconnect app"

    @property
    def provider_label(self) -> str:
        return self.provider_labels.get(self.dns_provider, "")

    @property
    def dns_help_url(self) -> str:
        return {
            "cloudflare": "https://dash.cloudflare.com/",
            "godaddy": "https://dcc.godaddy.com/",
            "porkbun": "https://porkbun.com/account/domains",
        }.get(self.dns_provider, "")

    @property
    def dns_provider_named(self) -> bool:
        return bool(self.dns_help_url)

    @property
    def routing_uses_alias(self) -> bool:
        return self.dns_provider == "porkbun" and self.primary == self.dns_zone

    @property
    def provider_is_cloudflare(self) -> bool:
        return self.dns_provider == "cloudflare"

    @property
    def provider_edit_where(self) -> str:
        if self.dns_provider == "godaddy":
            return "Sign in to GoDaddy, open Domain Portfolio, select your domain, and choose DNS."
        if self.dns_provider == "porkbun":
            return "Sign in to Porkbun, open Domain Management, and select DNS next to your domain."
        if self.provider_is_cloudflare:
            return (
                "Open Cloudflare, select this domain, then open DNS and Records. "
                "Your registrar and DNS provider can be different; edit the zone "
                "that hosts this domain's DNS."
            )
        if self.dns_provider in ("other", "unsure"):
            return (
                "Open the DNS management page for this domain. Your registrar and "
                "DNS provider can be different. If someone else manages the "
                "domain, send them the copied instructions."
            )
        return (
            "Open the DNS management page for this domain. Your registrar and DNS "
            "provider can be different."
        )

    @property
    def provider_field_hint(self) -> str:
        if self.provider_is_cloudflare:
            return (
                "Cloudflare labels the record name as Name and the value as "
                "Content or Target. Use the relative name shown, and use @ when "
                "the record name is shown as @."
            )
        return (
            "DNS editors label the record name as Name or Host and the value as "
            "Value, Content or Target. Some append the domain to a relative name; "
            "others require the complete name. Use the field that matches the "
            "editor you have."
        )

    @property
    def provider_proxy_hint(self) -> str:
        if not self.provider_is_cloudflare:
            return ""
        return (
            "For every website routing CNAME, set Proxy to DNS only. A proxied "
            "CNAME can stop Easley from completing the connection."
        )

    @property
    def provider_root_hint(self) -> str:
        if self.provider_is_cloudflare:
            return (
                "This is a root domain. Use @ as the name for the website routing "
                "CNAME and set Proxy to DNS only. Cloudflare flattens the root "
                "CNAME; the TXT records use the names shown."
            )
        return (
            "This is a root domain. Website routing needs CNAME flattening or "
            "ALIAS support at your DNS provider. If your provider cannot flatten "
            "a root CNAME, do not change website records; ask your DNS "
            "administrator or Easley operator, or use a subdomain instead. Do not "
            "use IP addresses copied from a DNS lookup."
        )

    @property
    def provider_subdomain_hint(self) -> str:
        if self.provider_is_cloudflare:
            return (
                "This is a subdomain. Use the exact relative name shown for each "
                "record and set any routing CNAME to DNS only."
            )
        return (
            "This is a subdomain. Add an ordinary CNAME for website routing at the "
            "exact relative name shown, using the displayed target."
        )

    @property
    def routing_hint(self) -> str:
        if self.provider_is_cloudflare and self.primary_is_root:
            return (
                "In Cloudflare, use @ as the routing CNAME name and set Proxy to "
                "DNS only. Cloudflare flattens that root CNAME."
            )
        if self.provider_is_cloudflare:
            return (
                "In Cloudflare, use the exact relative name shown and set Proxy to "
                "DNS only."
            )
        if self.primary_is_root:
            return (
                "A root routing record needs CNAME flattening or ALIAS support at "
                "your DNS provider. If it is unavailable, stop before changing "
                "traffic."
            )
        return (
            "Add an ordinary CNAME at the exact relative name shown, using the "
            "displayed target."
        )

    @property
    def ownership_group(self) -> DNSRecordGroup | None:
        if not self.ownership_records:
            return None
        return DNSRecordGroup(
            key="ownership",
            title="Verify ownership",
            intro=(
                "Add this record at your DNS provider. It proves this workspace "
                "controls the domain. It does not switch website traffic or "
                "change email. Keep it in place while the domain is connected."
            ),
            records=self.ownership_records,
            completed=self.ownership.passed,
        )

    @property
    def https_groups(self) -> list[DNSRecordGroup]:
        """Certificate records and extra hostname verification records."""
        groups: list[DNSRecordGroup] = []
        if self.provider_records and not self.provider_is_cloudflare:
            groups.append(
                DNSRecordGroup(
                    key="provider",
                    title="Additional hostname verification",
                    intro=(
                        "This record prepares hostname activation. Add it "
                        "separately from the Easley ownership record and the "
                        "certificate records. If you manage DNS in Cloudflare, "
                        "select Cloudflare under Technical details and checks; this "
                        "extra record does not apply there."
                    ),
                    records=self.provider_records,
                )
            )
        if self.https_records:
            groups.append(
                DNSRecordGroup(
                    key="https",
                    title="Prepare HTTPS",
                    intro=(
                        "Add every TXT value below to prepare HTTPS. These records "
                        "do not switch your website traffic. If the name repeats, "
                        "create separate TXT records with that same name, one for "
                        "each value. If your DNS editor groups values, add each on "
                        "its own line. Do not join the values or replace one with "
                        "another. Keep the records for renewal."
                    ),
                    records=self.https_records,
                )
            )
        return groups

    @property
    def routing_group(self) -> DNSRecordGroup | None:
        if not self.routing_records:
            return None
        return DNSRecordGroup(
            key="routing",
            title="Switch website traffic",
            intro=(
                "Replace only the conflicting website records for this exact "
                "hostname. Leave email, verification and unrelated records in "
                "place."
            ),
            records=self.routing_records,
            routing=True,
            completed=all(record.passed for record in self.routing_records),
        )

    @property
    def stage_groups(self) -> list[DNSRecordGroup]:
        if self.stage == DOMAIN_STAGE_OWNERSHIP:
            group = self.ownership_group
            return [group] if group is not None else []
        if self.stage == DOMAIN_STAGE_POINT:
            groups = self.https_groups
            group = self.routing_group
            if group is not None:
                groups.append(group)
            return groups
        return self.record_groups

    @property
    def record_groups(self) -> list[DNSRecordGroup]:
        groups: list[DNSRecordGroup] = []
        group = self.ownership_group
        if group is not None:
            groups.append(group)
        groups.extend(self.https_groups)
        routing = self.routing_group
        if routing is not None:
            groups.append(routing)
        return groups

    @property
    def instructions_text(self) -> str:
        """Plain-text DNS instructions for the current stage."""
        stages = self.stage_groups
        blocks = [
            f"DNS instructions for {self.primary}",
            "Where to edit\n" + self.provider_edit_where,
            "Field names\n" + self.provider_field_hint,
        ]
        if self.stage != DOMAIN_STAGE_OWNERSHIP:
            label = "Root domain" if self.primary_is_root else "Subdomain"
            hint = (
                self.provider_root_hint
                if self.primary_is_root
                else self.provider_subdomain_hint
            )
            blocks.append(label + "\n" + hint)
            if self.provider_proxy_hint:
                blocks.append("Proxy setting\n" + self.provider_proxy_hint)
        for group in stages:
            parts = [group.title, group.intro]
            if group.routing:
                parts.append(
                    "Before changing traffic, save your existing website records. "
                    "Replace only conflicting A, AAAA or CNAME records for this "
                    "exact hostname. Preserve mail, verification and unrelated "
                    "subdomain records."
                )
            for index, record in enumerate(group.records, start=1):
                record_lines = [
                    f"{index}. Type: {record.type}",
                    f"   Name: {record.name or '(leave blank)'}",
                    f"   Full name: {record.full_name}",
                    f"   Value: {record.value}",
                ]
                if record.ttl:
                    record_lines.append(f"   TTL: {record.ttl}")
                if record.proxy and self.provider_is_cloudflare:
                    record_lines.append(f"   Proxy: {record.proxy}")
                if record.note and (
                    not record.proxy or self.provider_is_cloudflare
                ):
                    record_lines.append(f"   Note: {record.note}")
                parts.append("\n".join(record_lines))
            blocks.append("\n".join(parts))
        if not stages:
            blocks.append("No DNS records are needed for the current step.")
        blocks.append(
            "Copy this text to whoever manages DNS. Do not share an Easley "
            "password, DNS account credentials or provider API tokens."
        )
        return "\n\n".join(blocks) + "\n"

    @property
    def next_action(self) -> str:
        if self.is_disconnecting:
            if self.needs_attention and self.attention:
                return self.attention
            return (
                "No action is needed right now. Easley finishes cleanup in the "
                "background."
            )
        if self.stage == DOMAIN_STAGE_OWNERSHIP:
            if self.can_verify_now:
                return "Add the ownership TXT record, then check ownership."
            if self.is_owner:
                return (
                    "Review the ownership record. If your claim expired, remove "
                    "the domain and add it again."
                )
            return (
                "The workspace owner adds the ownership record and checks it. You "
                "can review the status here."
            )
        if self.stage == DOMAIN_STAGE_POINT and not self.provisioning_available:
            return (
                "Easley needs to finish its shared domain setup before you can "
                 "connect this domain. Contact your Easley operator. You do not need an "
                "API token, server access or tunnel configuration."
            )
        if self.stage == DOMAIN_STAGE_POINT:
            if self.app_unavailable:
                return (
                    "Start or deploy the selected app before switching website "
                    "traffic. A stopped app cannot serve either address."
                )
            if not self.has_app:
                if self.can_prepare:
                    return "Choose an app you created and prepare HTTPS."
                return (
                    "An app's creator in this workspace chooses the app and "
                    "prepares HTTPS. You can review the current state here."
                )
            if self.awaiting_connection:
                if self.routing.failed and self.attention:
                    return self.attention
                return (
                    "Add or correct the website routing records, then check the "
                    "connection."
                )
            if not self.https.passed:
                if self.can_check and self.https_groups:
                    return (
                        "Add every certificate and verification record shown, then "
                        "check HTTPS."
                    )
                return (
                    "Easley is preparing HTTPS. Return here for the current "
                    "records and check again."
                )
            if self.can_request_connection:
                return (
                    "Continue to website switch. Your current website stays "
                    "unchanged until you replace its DNS records."
                )
            return (
                "The app's creator continues to the website switch from their own "
                "signed-in session. You can review the current state here."
            )
        if self.app_unavailable:
            return (
                "The app is unavailable, so this address cannot show it. Start or "
                "deploy the app from the dashboard."
            )
        if self.needs_attention and self.attention:
            return self.attention
        return (
            "Open the custom address and check the pages, forms and app-owned "
            "sign-in you use."
        )


# --- Administration --------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AdminWorkspace:
    id: int = 0
    name: str = ""
    kind: str = ""
    owner_email: str = ""
    created: str = ""
    running_apps: int = 0
    scope: str = "standard"
    join_mode: str = "email"

    @property
    def personal(self) -> bool:
        return self.kind == "personal" and self.scope == "standard"

    @property
    def managed(self) -> bool:
        return self.scope == "managed"

    @property
    def operator(self) -> bool:
        return self.scope == "operator"

    @property
    def scope_label(self) -> str:
        if self.scope == "managed":
            return "Managed"
        if self.scope == "operator":
            return "Operator"
        return "Personal" if self.kind == "personal" else "Company"

    @property
    def access_label(self) -> str:
        return access_mode_label(self.join_mode)


@dataclass(frozen=True, slots=True)
class AdminWorkspaceApp:
    id: str = ""
    name: str = ""
    public: bool = False
    active: bool = False
    status: str = ""
    public_url: str = ""
    creator_email: str = ""
    created_at: datetime | None = None
    updated_by_email: str = ""
    updated_at: datetime | None = None

    @property
    def created(self) -> str:
        return day_time(self.created_at)

    @property
    def updated(self) -> str:
        return day_time(self.updated_at)


@dataclass(frozen=True, slots=True)
class AdminWorkspaceMember:
    email: str = ""
    pending: bool = False
    created_at: datetime | None = None
    expires_at: datetime | None = None
    user_id: int = 0

    @property
    def created(self) -> str:
        return day_time(self.created_at)

    @property
    def expires(self) -> str:
        return day_time(self.expires_at)


@dataclass(frozen=True, slots=True)
class AdminMemberRemoveRecipient:
    id: int = 0
    email: str = ""


@dataclass(slots=True)
class AdminMemberRemoveData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    workspace_id: int = 0
    member_id: int = 0
    member_email: str = ""
    workspace_name: str = ""
    apps: list[str] = field(default_factory=list)
    recipients: list[AdminMemberRemoveRecipient] = field(default_factory=list)
    default_recipient_id: int | None = None
    expected_apps: str = ""
    error: str = ""

    @property
    def default_recipient_email(self) -> str:
        return next((item.email for item in self.recipients if item.id == self.default_recipient_id), "")

    @property
    def can_remove(self) -> bool:
        return not self.apps or bool(self.recipients)

    @property
    def action_url(self) -> str:
        return (
            f"/admin/workspaces/{self.workspace_id}/members/"
            f"{self.member_id}/remove"
        )

    @property
    def back_url(self) -> str:
        return f"/admin/workspaces/{self.workspace_id}#workspace-invitations"


@dataclass(frozen=True, slots=True)
class AdminInvitation:
    """One workspace invitation without its link secret."""

    id: str = ""
    email: str = ""
    delivery_email: str = ""
    issuer: str = ""
    status: str = ""
    created_at: datetime | None = None
    expires_at: datetime | None = None

    @property
    def created(self) -> str:
        return day_time(self.created_at)

    @property
    def expires(self) -> str:
        return day_time(self.expires_at)

    @property
    def recipient(self) -> str:
        return self.email or self.delivery_email or ""

    @property
    def restriction(self) -> str:
        if self.email:
            return f"Only {self.email}"
        return "Anyone with the invite link"


_AUDIT_CHANGE_LABELS = {
    "app_limit": "App limit",
    "member_limit": "Member limit",
    "join_mode": "Join mode",
    "admitted_domain": "Admitted domain",
    "custom_domains_enabled": "Custom domains",
    "public": "Public",
    "team_editing": "Team editing",
    "serving": "Serving",
    "scopes": "Scopes",
}
_AUDIT_MISSING = object()


def _audit_text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _audit_value_text(value: object) -> str:
    if value is _AUDIT_MISSING:
        return "—"
    if value is None:
        return "Not set"
    if type(value) is bool:
        return "On" if value else "Off"
    if isinstance(value, str):
        return value or "None"
    return str(value)


def audit_action_label(action: str) -> str:
    return {
        "workspace_created": "Workspace created",
        "access_changed": "Access changed",
        "hosting_changed": "Hosting changed",
        "limits_changed": "Limits changed",
        "invite_created": "Invitation created",
        "invite_reissued": "Invitation reissued",
        "invite_revoked": "Invitation revoked",
        "invite_accepted": "Invitation accepted",
        "domain_verified_automatically": "Domain ownership verified automatically",
        "oauth_grant_revoked_on_reuse": "OAuth grant revoked after reuse detection",
    }.get(action, action.replace("_", " ").capitalize())


@dataclass(frozen=True, slots=True)
class AdminHistoryChange:
    """One projected before/after change value."""

    label: str = ""
    before: str = ""
    after: str = ""


@dataclass(frozen=True, slots=True)
class AuditFilterView:
    """Normalized audit filter values for rendering the shared filter form."""

    from_: str = ""
    to: str = ""
    actor: str = ""
    app_id: str = ""
    action: str = ""
    outcome: str = ""
    source: str = ""

    @classmethod
    def from_params(cls, params: dict[str, str]) -> "AuditFilterView":
        return cls(
            from_=params.get("from", ""),
            to=params.get("to", ""),
            actor=params.get("actor", ""),
            app_id=params.get("app_id", ""),
            action=params.get("action", ""),
            outcome=params.get("outcome", ""),
            source=params.get("source", ""),
        )

    @property
    def is_active(self) -> bool:
        return any(
            (
                self.from_,
                self.to,
                self.actor,
                self.app_id,
                self.action,
                self.outcome,
                self.source,
            )
        )


@dataclass(frozen=True, slots=True)
class AdminHistoryEvent:
    """One sanitized projected workspace audit entry."""

    id: int = 0
    actor_email: str = ""
    action: str = ""
    outcome: str = "accepted"
    source: str = "unknown"
    detail: str = ""
    target_items: tuple[tuple[str, str], ...] = ()
    changes: tuple[AdminHistoryChange, ...] = ()
    created_at: datetime | None = None

    @classmethod
    def from_record(cls, event, app_names: dict[str, str]) -> "AdminHistoryEvent":
        """Build display fields only from the sanitized projected record."""
        actor_type = _audit_text(event.get("actor_type")) or "account"
        actor_email = _audit_text(event.get("actor_email"))
        if actor_type == "system":
            actor = "Easley"
        elif actor_type == "unauthenticated":
            actor = "Unauthenticated"
        elif actor_type == "unknown":
            actor = actor_email or "Unknown"
        elif actor_email:
            actor = actor_email
        else:
            actor = "Unknown account"
        try:
            created_at = datetime.fromisoformat(event["time"])
        except (ValueError, TypeError):
            created_at = None

        before = event.get("before")
        after = event.get("after")
        if not isinstance(before, dict):
            before = {}
        if not isinstance(after, dict):
            after = {}
        keys = dict.fromkeys((*before, *after))
        changes = tuple(
            AdminHistoryChange(
                label=_AUDIT_CHANGE_LABELS[key],
                before=_audit_value_text(before.get(key, _AUDIT_MISSING)),
                after=_audit_value_text(after.get(key, _AUDIT_MISSING)),
            )
            for key in keys
            if key in _AUDIT_CHANGE_LABELS and (
                before.get(key, _AUDIT_MISSING) != after.get(key, _AUDIT_MISSING)
            )
        )

        targets: list[tuple[str, str]] = []
        app_id = _audit_text(event.get("app_id"))
        detail = _audit_text(event.get("detail"))
        if app_id:
            targets.append(("App", app_names.get(app_id, "Unknown app")))
            if detail in (app_id, f"{app_id}, operation {event.get('operation_id')}"):
                detail = ""
        for label, name in (
            ("Domain", "hostname"), ("Domain ID", "domain_id"),
            ("Group", "domain_group_id"), ("Invitation", "invite_id"),
        ):
            value = _audit_text(event.get(name))
            if value:
                targets.append((label, value))
        for label, name, prefix in (
            ("Generation", "generation", ""), ("Operation", "operation_id", "#"),
            ("Source version", "source_version", "v"),
            ("Restored from", "restored_from_version", "v"),
            ("Subject account", "subject_user_id", "#"),
        ):
            value = event.get(name)
            if type(value) is int:
                targets.append((label, f"{prefix}{value}"))

        return cls(
            id=event["id"],
            actor_email=actor,
            action=_audit_text(event.get("action")),
            outcome=_audit_text(event.get("outcome")) or "accepted",
            source=_audit_text(event.get("source")) or "unknown",
            detail=detail,
            target_items=tuple(targets),
            changes=changes,
            created_at=created_at,
        )

    @property
    def created_date(self) -> str:
        return _utc(self.created_at).strftime("%d %b %Y") if self.created_at else ""

    @property
    def created_time(self) -> str:
        return _utc(self.created_at).strftime("%H:%M UTC") if self.created_at else ""

    @property
    def action_label(self) -> str:
        return audit_action_label(self.action)

    @property
    def source_label(self) -> str:
        return {
            "dashboard": "Dashboard",
            "api": "API",
            "mcp": "MCP",
            "operator_cli": "Operator CLI",
            "system": "System",
            "unknown": "Unknown",
        }.get(self.source, self.source)

@dataclass(slots=True)
class AdminWorkspaceData:
    chrome: PageChrome = field(default_factory=PageChrome)
    workspace: AdminWorkspace = field(default_factory=AdminWorkspace)
    apps: list[AdminWorkspaceApp] = field(default_factory=list)
    after: str = ""
    next_after: str = ""
    members: list[AdminWorkspaceMember] = field(default_factory=list)
    member_after: str = ""
    next_member_after: str = ""
    member_removed: bool = False
    app_limit: int = 0
    member_limit: int = 0
    default_app_limit: int = 0
    default_member_limit: int = 0
    limits_revision: int = 0
    limits_saved: bool = False
    policy_scope: str = "standard"
    join_mode: str = "email"
    admitted_domain: str = ""
    custom_domains_enabled: bool = True
    policy_revision: int = 0
    access_saved: bool = False
    hosting_saved: bool = False
    access_error: str = ""
    hosting_error: str = ""
    confirm_access: bool = False
    confirm_join_mode: str = ""
    confirm_admitted_domain: str = ""
    confirm_revocations: int = 0
    confirm_current_label: str = ""
    confirm_new_label: str = ""
    install_hosting_configured: bool = False
    install_hosting_label: str = ""
    usage_capacity: str = ""
    available_places: int = 0
    invitations: list[AdminInvitation] = field(default_factory=list)
    invite_email: str = ""
    invite_send_email: bool = False
    invite_error: str = ""
    invite_url: str = ""
    invite_expires: str = ""
    invite_recipient: str = ""
    invite_restriction: str = ""
    invite_notice: str = ""
    history: list[AdminHistoryEvent] = field(default_factory=list)
    history_before: int = 0
    history_next_before: int = 0
    audit_filters: AuditFilterView = field(default_factory=AuditFilterView)
    audit_form_action: str = ""
    audit_clear_url: str = ""
    audit_export_json_url: str = ""
    audit_export_csv_url: str = ""
    audit_hidden_fields: list[tuple[str, str]] = field(default_factory=list)
    audit_app_options: tuple[tuple[str, str], ...] = ()
    audit_action_options: tuple[tuple[str, str], ...] = ()
    audit_outcome_options: tuple[str, ...] = ()
    audit_source_options: tuple[str, ...] = ()
    history_newest_url: str = ""
    history_older_url: str = ""
    apps_first_url: str = ""
    apps_more_url: str = ""
    members_first_url: str = ""
    members_more_url: str = ""
    join_mode_label: str = ""
    scope_label: str = ""

    @property
    def canonical_join_label(self) -> str:
        return access_mode_label(self.join_mode, self.admitted_domain)

    @property
    def canonical_scope_label(self) -> str:
        return {
            "operator": "Operator workspace",
            "managed": "Managed workspace",
            "standard": "Standard workspace",
        }.get(self.policy_scope, self.policy_scope or "Standard workspace")


def access_mode_label(join_mode: str, admitted_domain: str = "") -> str:
    if join_mode == "link":
        return "Anyone with an invite link"
    if join_mode == "domain":
        return "Verified work domain" + (f" ({admitted_domain})" if admitted_domain else "")
    return "Invite a specific email"


@dataclass(slots=True)
class AdminData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    workspaces: list[AdminWorkspace] = field(default_factory=list)
    error: str = ""
    workspace_name: str = ""
    join_mode: str = "email"
    admitted_domain: str = ""
    custom_domains_enabled: bool = True
    inherit_app_limit: int = 0
    inherit_member_limit: int = 0
    personal_name: str = ""
    personal_email: str = ""
    personal_error: str = ""
    personal_approved: bool = False
    personal_login_url: str = ""


@dataclass(slots=True)
class AdminLoginData:
    chrome: PageChrome = field(default_factory=PageChrome)
    csrf_token: str = ""
    email: str = ""
    error: str = ""


# Re-export homepage types callers commonly attach to page data.
__all__ = [
    "ActivityData",
    "ActivityFilter",
    "ActivityView",
    "AdminData",
    "AdminHistoryChange",
    "AdminHistoryEvent",
    "AdminInvitation",
    "AdminLoginData",
    "AdminMemberRemoveData",
    "AdminMemberRemoveRecipient",
    "AdminWorkspace",
    "AdminWorkspaceApp",
    "AdminWorkspaceData",
    "AdminWorkspaceMember",
    "Alternate",
    "AppView",
    "AuditFilterView",
    "CheckEmailData",
    "ConnectData",
    "ConnectionRecoveryData",
    "ConsentData",
    "DNSRecordGroup",
    "DNSRecordView",
    "DeleteConfirmData",
    "DomainActionConfirm",
    "DomainAppView",
    "DomainCheckView",
    "DomainDetailData",
    "DomainHostView",
    "DomainSummaryView",
    "DomainsListData",
    "ErrorData",
    "FAQQuestion",
    "HistoryData",
    "HomeData",
    "HomepageData",
    "HomepageDemo",
    "InviteData",
    "LanguageLink",
    "LinkPageData",
    "NotAllowedData",
    "PageChrome",
    "PasswordResetData",
    "PasswordResetLinkData",
    "RestoreConfirmData",
    "RevisionView",
    "SignInData",
    "SignupCheckEmailData",
    "SignupErrorData",
    "SignupInvitationNotice",
    "SignupLinkData",
    "SignupSetupData",
    "SignupStartData",
    "SiteNotFoundData",
    "WorkspaceMember",
    "WorkspaceMembersData",
    "WorkspaceQuota",
    "dashboard_time",
    "day_time",
    "domain_status_label",
    "domain_time",
    "homepage_en_chrome",
    "homepage_ja_chrome",
    "password_reset_continuation",
    "request_timestamp",
    "sign_in_continuation",
    "signup_continuation",
]
