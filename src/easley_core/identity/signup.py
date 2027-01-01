"""Self-service signup proofs, setup authority and personal workspace creation.

A verified link or code starts one browser-bound setup. A completed receipt
identifies the result of a retry without issuing another session.
"""

from __future__ import annotations

import re
import secrets
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import workspace_policy
from ..audit import record_history
from ..membership import active_member_condition, is_removed
from ..store import models
from ..store.invariants import workspace_name_key as _workspace_name_key
from . import credentials

if TYPE_CHECKING:
    from ..store.database import Database

PROOF_TTL = timedelta(minutes=15)
SETUP_TTL = timedelta(minutes=15)
RESEND_COOLDOWN = timedelta(seconds=60)
DEFAULT_MEMBER_LIMIT = 3
CODE_ATTEMPT_LIMIT = 5

_PERSONAL_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "yahoo.com",
    "ymail.com",
    "rocketmail.com",
    "protonmail.com",
    "proton.me",
    "pm.me",
    "aol.com",
    "gmx.com",
    "gmx.de",
    "mail.com",
    "fastmail.com",
    "zoho.com",
    "tutanota.com",
    "tuta.io",
    "hey.com",
    "yandex.com",
    "qq.com",
}

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
_DOMAIN_PAGE = re.compile(r"^/workspace/domains/cdg_[0-9a-f]{32}$")

_RESERVED_HOSTS = {
    "www",
    "api",
    "app",
    "admin",
    "mcp",
    "assets",
    "static",
    "mail",
    "smtp",
    "ns1",
    "ns2",
    "health",
    "__easley",
}


class IdentityError(Exception):
    """A signup, sign-in or workspace-name operation was refused."""


class InvalidEmail(IdentityError):
    """The address is not a normalized work or personal email address."""


class InvalidReturnTo(IdentityError):
    """The continuation is not a local dashboard or sign-in route."""


class ProofTooSoon(IdentityError):
    """The shared per-email proof cooldown is still active."""


class LinkNotFound(IdentityError):
    """No signup or login proof matches the presented link."""


class LinkExpired(IdentityError):
    """The emailed link or code has expired."""


class LinkUsed(IdentityError):
    """The emailed link or code was already consumed."""


class CodeNotFound(IdentityError):
    """No login request matches the presented request ID."""


class CodeExpired(IdentityError):
    """The login request has expired."""


class CodeUsed(IdentityError):
    """The login request was already consumed."""


class CodeTooMany(IdentityError):
    """The login or signup code reached its attempt cap."""


class CodeMismatch(IdentityError):
    """The submitted code does not match the stored proof."""


class WrongBrowser(IdentityError):
    """The proof or setup belongs to a different browser binding."""


class AccountExists(IdentityError):
    """The verified address already owns an account."""


class InvitationPending(IdentityError):
    """A pending invitation needs the person's explicit choice."""


class InvalidCSRF(IdentityError):
    """The setup form proof does not match the setup record."""


class SetupNotFound(IdentityError):
    """No signup setup matches the presented token."""


class SetupExpired(IdentityError):
    """The signup setup is expired or revoked."""


class WorkspaceNameInvalid(IdentityError):
    """The requested self-service workspace name is outside the display rules."""


class WorkspaceNameUnavailable(IdentityError):
    """An equivalent workspace name is already claimed."""


class WorkspaceNotRegistered(IdentityError):
    """No existing workspace owns the email's exact domain."""


class SignupDisabled(IdentityError):
    """Public self-service workspace signup is disabled on this installation."""


class PasswordRequired(IdentityError):
    """The account has a member password and cannot use an emailed proof."""


class AdminPasswordRequired(PasswordRequired):
    """An operator workspace account signs in with its administrator password."""


class MembershipConflict(IdentityError):
    """The address already belongs to another workspace."""


class MemberRemoved(IdentityError):
    """The account's workspace access has been removed."""


class HostUnavailable(IdentityError):
    """No collision-free workspace host could be allocated."""


class StoreInconsistent(IdentityError):
    """A stored row does not match the expected signup or sign-in state."""


class MemberLimitReached(IdentityError):
    """The workspace member allowance is fully committed."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        super().__init__(
            f"workspace member limit reached ({limit}); raise "
            "WORKSPACE_MEMBER_LIMIT or set a larger workspace member limit override"
        )


class ProofOutcome(StrEnum):
    """Classification of one signup link or code attempt."""

    OK = "ok"
    NOT_FOUND = "not_found"
    EXPIRED = "expired"
    CONSUMED = "consumed"
    BOUND = "bound"
    CODE_TOO_MANY = "code_too_many"
    CODE_MISMATCH = "code_mismatch"
    ACCOUNT_EXISTS = "account_exists"


class CompleteOutcome(StrEnum):
    """Classification of one setup completion attempt."""

    OK = "ok"
    NOT_FOUND = "not_found"
    EXPIRED = "expired"
    BOUND = "bound"
    CSRF = "csrf"
    ACCOUNT_EXISTS = "account_exists"
    INVITATION_PENDING = "invitation_pending"
    ALREADY_COMPLETED = "already_completed"


@dataclass(frozen=True, slots=True)
class WorkspaceName:
    """A validated self-service name and its installation-wide claim key."""

    display: str
    key: str


@dataclass(frozen=True, slots=True)
class UserView:
    """Stored account fields returned outside a transaction."""

    id: int
    email: str
    workspace_id: int
    created_at: str


@dataclass(frozen=True, slots=True)
class WorkspaceView:
    """Stored workspace fields returned outside a transaction."""

    id: int
    kind: str
    domain: str
    name: str
    owner_email: str
    host: str
    plan: str
    created_at: str


@dataclass(frozen=True, slots=True)
class SignInResult:
    """An account and workspace resolved by signup or sign-in."""

    user: UserView
    workspace: WorkspaceView
    created_workspace: bool = False
    created_user: bool = False


@dataclass(frozen=True, slots=True)
class SignupStart:
    """Plaintext browser credentials and emailed proof for a new signup."""

    request_id: str
    browser_binding: str
    link_token: str
    code: str
    email: str
    return_to: str


@dataclass(frozen=True, slots=True)
class SignupVerified:
    """Browser-bound setup authority issued after a verified email."""

    setup_token: str
    csrf_token: str
    email: str
    return_to: str


@dataclass(frozen=True, slots=True)
class SignupSetupView:
    """Stored setup authority, including a completed receipt."""

    id_hash: str
    source_request_id: str
    email: str
    return_to: str
    browser_binding_hash: str
    csrf_hash: str
    expires_at: str
    revoked_at: str | None
    completed_at: str | None
    completed_workspace_id: int | None
    completed_user_id: int | None
    created_at: str


@dataclass(frozen=True, slots=True)
class SignupCompletion:
    """A new session or a bound receipt for an already-completed setup."""

    return_to: str
    user_id: int
    workspace_id: int
    already_completed: bool
    session_token: str | None = None
    csrf_token: str | None = None
    result: SignInResult | None = None


@dataclass(frozen=True, slots=True)
class InvitationNotice:
    """A pending invitation shown before a personal workspace is created."""

    workspace_id: int
    workspace_name: str
    workspace_kind: str
    expires_at: str


@dataclass(frozen=True, slots=True)
class MemberUsage:
    """Point-in-time member and invitation counts for one workspace."""

    limit: int
    members: int
    pending: int
    remaining: int


def _collapse_spaces(value: str) -> str:
    result: list[str] = []
    space = False
    for char in value:
        if char == " ":
            if not space:
                result.append(char)
                space = True
            continue
        space = False
        result.append(char)
    return "".join(result)


def workspace_name_key(raw: str) -> str:
    """Return the NFKC-normalized, case-folded name claim key."""
    return _workspace_name_key(raw)


def validate_workspace_name(raw: str) -> WorkspaceName:
    """Apply the self-service display rules and return the display and key."""
    display = unicodedata.normalize("NFC", raw.strip())
    display = _collapse_spaces(display)
    if len(display) < 4 or len(display) > 60:
        raise WorkspaceNameInvalid("workspace name must be 4 to 60 characters")
    claimed = False
    for char in display:
        if char in " -_":
            continue
        category = unicodedata.category(char)
        if category.startswith("L") or category.startswith("M") or category == "Nd":
            if category.startswith("L") or category == "Nd":
                claimed = True
            continue
        raise WorkspaceNameInvalid("workspace name contains an unsupported character")
    if not claimed:
        raise WorkspaceNameInvalid("workspace name needs a letter or digit")
    key = workspace_name_key(display)
    if not key:
        raise WorkspaceNameInvalid("workspace name has no claim key")
    return WorkspaceName(display, key)


def normalize_email(raw: str) -> str:
    """Return the lower-case address when it has a valid dotted domain."""
    email = raw.strip().lower()
    if _EMAIL.fullmatch(email) is None:
        raise InvalidEmail("invalid email address")
    domain = _email_domain(email)
    if domain == "" or len(domain) > 253:
        raise InvalidEmail("invalid email domain")
    for label in domain.split("."):
        if len(label) < 1 or len(label) > 63 or _DOMAIN_LABEL.fullmatch(label) is None:
            raise InvalidEmail("invalid email domain")
    return email


def _email_domain(email: str) -> str:
    at = email.rfind("@")
    if at < 0 or at == len(email) - 1:
        return ""
    return email[at + 1 :].lower()


def validate_return_to(return_to: str) -> str:
    """Accept only local dashboard, member, domain and handoff continuations."""
    if return_to == "":
        return ""
    if any(ord(char) < 0x20 or ord(char) == 0x7F or char == "\\" for char in return_to):
        raise InvalidReturnTo("return path contains invalid characters")
    if not return_to.startswith("/") or return_to.startswith("//"):
        raise InvalidReturnTo("return path must be local")
    if return_to in ("/", "/dashboard/", "/admin", "/workspace/members"):
        return return_to
    if return_to == "/workspace/domains" or _DOMAIN_PAGE.fullmatch(return_to):
        return return_to
    if return_to.startswith("/enter?") or return_to.startswith("/oauth/authorize?"):
        return return_to
    raise InvalidReturnTo("return path is not an allowed continuation")


def _now(value: datetime | None) -> datetime:
    if value is None:
        value = credentials.utcnow()
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _instant(value: str | None) -> datetime | None:
    if not isinstance(value, str) or value == "":
        return None
    text = value
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _user(session: Session, email: str) -> models.User | None:
    return session.scalar(select(models.User).where(models.User.email == email))


def _workspace_by_id(session: Session, workspace_id: int) -> models.Workspace | None:
    return session.scalar(
        select(models.Workspace).where(models.Workspace.id == workspace_id)
    )


def _workspace_by_domain(session: Session, domain: str) -> models.Workspace | None:
    return session.scalar(
        select(models.Workspace).where(models.Workspace.domain == domain)
    )


def _admission(session: Session, email: str) -> models.PersonalWorkspaceAdmission | None:
    return session.scalar(
        select(models.PersonalWorkspaceAdmission).where(
            models.PersonalWorkspaceAdmission.email == email
        )
    )


def pending_approval_name(db: Database, email: str) -> str:
    """Return the operator's suggested name for a verified signup address."""
    with db.read() as session:
        admission = _admission(session, email)
        if admission is not None and not admission.activated_workspace_id:
            return admission.name
        return ""


def _latest_proof_created(session: Session, email: str) -> datetime | None:
    latest: datetime | None = None
    for value in session.scalars(
        select(models.LoginRequest.created_at).where(models.LoginRequest.email == email)
    ):
        stamp = _instant(value)
        if stamp is not None and (latest is None or stamp > latest):
            latest = stamp
    for value in session.scalars(
        select(models.SignupRequest.created_at).where(
            models.SignupRequest.email == email
        )
    ):
        stamp = _instant(value)
        if stamp is not None and (latest is None or stamp > latest):
            latest = stamp
    return latest


def _invalidate_proof_requests(
    session: Session, email: str, now: datetime
) -> None:
    stamp = credentials.stamp(now)
    for model in (models.LoginRequest, models.SignupRequest):
        session.execute(
            update(model)
            .where(model.email == email, model.consumed_at.is_(None))
            .values(consumed_at=stamp)
        )


def _revoke_unfinished_setups(session: Session, email: str, now: datetime) -> None:
    session.execute(
        update(models.SignupSetup)
        .where(
            models.SignupSetup.email == email,
            models.SignupSetup.completed_at.is_(None),
            models.SignupSetup.revoked_at.is_(None),
        )
        .values(revoked_at=credentials.stamp(now))
    )


def _replace_proof_authority(
    session: Session, email: str, cooldown: timedelta, now: datetime
) -> None:
    latest = _latest_proof_created(session, email)
    if cooldown > timedelta(0) and latest is not None and now - latest < cooldown:
        raise ProofTooSoon("email proof request cooldown is active")
    _invalidate_proof_requests(session, email, now)
    _revoke_unfinished_setups(session, email, now)


def _require_member_password_absent(session: Session, email: str) -> None:
    enrolled = session.scalar(
        select(models.MemberPassword.user_id)
        .join(models.User, models.MemberPassword.user_id == models.User.id)
        .where(models.User.email == email)
        .limit(1)
    )
    if enrolled is not None:
        raise PasswordRequired("member password sign-in is required")


def _existing_hosts(session: Session) -> set[str]:
    hosts = set(session.scalars(select(models.Workspace.host)))
    hosts.update(
        origin
        for origin in session.scalars(select(models.App.origin))
        if origin != ""
    )
    return hosts


def _allocate_personal_host(session: Session) -> str:
    taken = _existing_hosts(session)
    for _ in range(32):
        host = "ws-" + secrets.token_hex(8)
        if host not in taken and host not in _RESERVED_HOSTS:
            return host
    raise HostUnavailable("no personal workspace host available")


def _claim_workspace_name(session: Session, key: str) -> None:
    if not key:
        return
    taken = session.scalar(
        select(models.Workspace.id).where(models.Workspace.name_key == key).limit(1)
    )
    if taken is not None:
        raise WorkspaceNameUnavailable("workspace name is unavailable")


def _workspace_view(workspace: models.Workspace) -> WorkspaceView:
    return WorkspaceView(
        id=workspace.id,
        kind=workspace.kind,
        domain=workspace.domain or "",
        name=workspace.name,
        owner_email=workspace.owner_email,
        host=workspace.host,
        plan=workspace.plan,
        created_at=workspace.created_at,
    )


def _user_view(user: models.User) -> UserView:
    return UserView(
        id=user.id,
        email=user.email,
        workspace_id=user.workspace_id,
        created_at=user.created_at,
    )


def _result(
    user: models.User,
    workspace: models.Workspace,
    *,
    created_workspace: bool,
    created_user: bool,
) -> SignInResult:
    return SignInResult(
        user=_user_view(user),
        workspace=_workspace_view(workspace),
        created_workspace=created_workspace,
        created_user=created_user,
    )


def _invite_policy_allows(
    policy: models.WorkspacePolicy, invite: models.BetaInvite
) -> bool:
    if policy.join_mode == "domain":
        return bool(
            invite.email
            and policy.admitted_domain
            and _email_domain(invite.email) == policy.admitted_domain
        )
    if policy.join_mode == "email":
        return bool(invite.email)
    return policy.join_mode == "link"


def invite_is_live(
    session: Session,
    invite: models.BetaInvite,
    workspace: models.Workspace,
    now: datetime,
    *,
    policy: models.WorkspacePolicy | None = None,
) -> bool:
    """Report whether one invitation is unexpired, unrevoked and allowed by policy."""
    if invite.consumed_at is not None or not credentials.is_active(
        invite.expires_at, now
    ):
        return False
    if invite.email:
        invitee = _user(session, invite.email)
        if invitee is not None and is_removed(session, invitee.id):
            return False
    metadata = session.get(models.InviteMetadata, invite.token_hash)
    if metadata is not None and metadata.revoked_at is not None:
        return False
    if policy is None:
        policy = workspace_policy.get_policy(session, workspace)
    if policy.scope == "operator":
        return False
    if not _invite_policy_allows(policy, invite):
        return False
    if metadata is not None and metadata.issuer == "member":
        inviter = session.get(models.User, invite.actor_user_id)
        return (
            inviter is not None and inviter.workspace_id == workspace.id
            and not is_removed(session, inviter.id)
        )
    if workspace.kind == "personal" and workspace.owner_email != "":
        issuer = metadata.issuer if metadata is not None else "owner"
        if issuer == "owner" and not _require_personal_owner(
            session, workspace, invite.actor_user_id
        ):
            return False
    elif workspace.kind == "personal":
        if metadata is not None and metadata.issuer == "owner":
            return False
    return True


def _live_invites(
    session: Session, workspace: models.Workspace, now: datetime
) -> list[models.BetaInvite]:
    policy = workspace_policy.get_policy(session, workspace)
    rows = session.scalars(
        select(models.BetaInvite).where(
            models.BetaInvite.workspace_id == workspace.id,
            models.BetaInvite.consumed_at.is_(None),
        )
    )
    return [
        invite
        for invite in rows
        if invite_is_live(session, invite, workspace, now, policy=policy)
    ]


def member_usage(
    session: Session, workspace: models.Workspace, now: datetime, default_limit: int
) -> MemberUsage:
    """Count joined members and live reservations for one workspace."""
    limit = workspace.member_limit or default_limit
    members = set(
        session.scalars(
            select(models.User.email).where(
                models.User.workspace_id == workspace.id,
                active_member_condition(models.User.id),
            )
        )
    )
    lowered = {email.lower() for email in members}
    pending = 0
    for invite in _live_invites(session, workspace, now):
        if invite.email and invite.email.lower() in lowered:
            continue
        pending += 1
    return MemberUsage(
        limit=limit,
        members=len(members),
        pending=pending,
        remaining=max(0, limit - len(members) - pending),
    )


def has_reservation(
    session: Session, workspace: models.Workspace, email: str, now: datetime
) -> bool:
    """Report whether email holds a live targeted invitation in this workspace."""
    for invite in _live_invites(session, workspace, now):
        if not invite.email:
            continue
        if invite.email.lower() == email.lower():
            return True
    return False


def _check_member_quota(
    session: Session,
    workspace: models.Workspace,
    email: str,
    now: datetime,
    default_limit: int,
) -> None:
    if has_reservation(session, workspace, email, now):
        return
    usage = member_usage(session, workspace, now, default_limit)
    if usage.remaining == 0:
        raise MemberLimitReached(usage.limit)


def _ensure_user(
    session: Session,
    email: str,
    workspace: models.Workspace,
    now: datetime,
    default_limit: int,
) -> tuple[models.User, bool]:
    existing = _user(session, email)
    if existing is not None:
        if is_removed(session, existing.id):
            raise MemberRemoved("member access was removed")
        if existing.workspace_id != workspace.id:
            raise MembershipConflict("address belongs to another workspace")
        return existing, False
    _check_member_quota(session, workspace, email, now, default_limit)
    user = models.User(
        email=email,
        workspace_id=workspace.id,
        created_at=credentials.stamp(now),
    )
    session.add(user)
    session.flush()
    return user, True


def _require_personal_owner(
    session: Session, workspace: models.Workspace, actor_id: int
) -> bool:
    if workspace.kind != "personal" or workspace.owner_email == "":
        return False
    owner = session.scalar(
        select(models.User.id).where(
            models.User.email == workspace.owner_email,
            models.User.workspace_id == workspace.id,
        )
    )
    return owner is not None and owner == actor_id


def _ensure_personal_workspace(
    session: Session,
    admission: models.PersonalWorkspaceAdmission,
    now: datetime,
) -> SignInResult:
    if _user(session, admission.email) is not None:
        raise MembershipConflict("address already owns an account")
    host = _allocate_personal_host(session)
    key = workspace_name_key(admission.name)
    _claim_workspace_name(session, key)
    workspace = models.Workspace(
        kind="personal",
        domain=None,
        name=admission.name,
        owner_email=admission.email,
        host=host,
        plan="free",
        created_at=credentials.stamp(now),
        name_key=key,
        app_limit=None,
        member_limit=None,
        limits_revision=0,
    )
    session.add(workspace)
    session.flush()
    user = models.User(
        email=admission.email,
        workspace_id=workspace.id,
        created_at=credentials.stamp(now),
    )
    session.add(user)
    session.flush()
    session.add(
        models.WorkspaceAdmission(
            workspace_id=workspace.id,
            actor_user_id=admission.actor_user_id,
            actor_email=admission.actor_email,
            waitlist_signup_id=admission.waitlist_signup_id or None,
            created_at=credentials.stamp(now),
        )
    )
    admission.activated_workspace_id = workspace.id
    record_history(
        session, workspace.id, user.id, "workspace_created", now,
        detail="Approved personal workspace",
        source="dashboard",
    )
    return _result(user, workspace, created_workspace=True, created_user=True)


def sign_in(
    session: Session, email: str, now: datetime, default_limit: int
) -> SignInResult:
    """Resolve an account, activate an approval or join the exact domain workspace."""
    existing = _user(session, email)
    if existing is not None:
        if is_removed(session, existing.id):
            raise MemberRemoved("member access was removed")
        workspace = _workspace_by_id(session, existing.workspace_id)
        if workspace is None:
            raise StoreInconsistent("account workspace is missing")
        if workspace_policy.get_policy(session, workspace).scope == "operator":
            raise AdminPasswordRequired(
                "administrator accounts sign in with their password at /admin/login"
            )
        return _result(
            existing, workspace, created_workspace=False, created_user=False
        )
    admission = _admission(session, email)
    if admission is not None:
        return _ensure_personal_workspace(session, admission, now)
    domain = _email_domain(email)
    if domain == "":
        raise WorkspaceNotRegistered("email has no domain")
    workspace = workspace_policy.workspace_for_domain(session, domain)
    if workspace is None:
        raise WorkspaceNotRegistered("workspace is not registered")
    user, created = _ensure_user(session, email, workspace, now, default_limit)
    if created:
        record_history(
            session, workspace.id, user.id, "member_joined", now,
            detail="Verified work domain",
            source="dashboard",
        )
    return _result(
        user, workspace, created_workspace=False, created_user=created
    )


def _issue_control_session(
    session: Session, user_id: int, now: datetime
) -> tuple[str, str]:
    if is_removed(session, user_id):
        raise MemberRemoved("member access was removed")
    row, token, csrf = credentials.new_control_session(user_id, now)
    session.add(row)
    return token, csrf


def _start_setup(
    session: Session,
    request: models.SignupRequest,
    setup_token: str,
    csrf_token: str,
    now: datetime,
) -> tuple[models.SignupSetup | None, ProofOutcome]:
    _invalidate_proof_requests(session, request.email, now)
    _revoke_unfinished_setups(session, request.email, now)
    if _user(session, request.email) is not None:
        return None, ProofOutcome.ACCOUNT_EXISTS
    setup = models.SignupSetup(
        id_hash=credentials.hash_secret(setup_token),
        source_request_id=request.id,
        email=request.email,
        return_to=request.return_to,
        browser_binding_hash=request.browser_binding_hash,
        csrf_hash=credentials.hash_secret(csrf_token),
        expires_at=credentials.stamp(now + SETUP_TTL),
        revoked_at=None,
        completed_at=None,
        completed_workspace_id=None,
        completed_user_id=None,
        created_at=credentials.stamp(now),
    )
    session.add(setup)
    return setup, ProofOutcome.OK


def _consume_link(
    session: Session,
    token_hash: str,
    browser_binding_hash: str,
    setup_token: str,
    csrf_token: str,
    now: datetime,
) -> tuple[models.SignupSetup | None, ProofOutcome]:
    request = session.scalar(
        select(models.SignupRequest).where(
            models.SignupRequest.token_hash == token_hash
        )
    )
    if request is None:
        return None, ProofOutcome.NOT_FOUND
    if request.browser_binding_hash != browser_binding_hash:
        return None, ProofOutcome.BOUND
    if request.consumed_at is not None:
        return None, ProofOutcome.CONSUMED
    if not credentials.is_active(request.expires_at, now):
        return None, ProofOutcome.EXPIRED
    return _start_setup(session, request, setup_token, csrf_token, now)


def _consume_code(
    session: Session,
    id_hash: str,
    code_hash: str,
    browser_binding_hash: str,
    setup_token: str,
    csrf_token: str,
    now: datetime,
) -> tuple[models.SignupSetup | None, ProofOutcome]:
    request = session.scalar(
        select(models.SignupRequest).where(models.SignupRequest.id == id_hash)
    )
    if request is None:
        return None, ProofOutcome.NOT_FOUND
    if request.browser_binding_hash != browser_binding_hash:
        return None, ProofOutcome.BOUND
    if request.consumed_at is not None:
        return None, ProofOutcome.CONSUMED
    if not credentials.is_active(request.expires_at, now):
        return None, ProofOutcome.EXPIRED
    if request.tries >= CODE_ATTEMPT_LIMIT:
        return None, ProofOutcome.CODE_TOO_MANY
    request.tries += 1
    if code_hash != request.code_hash:
        return None, ProofOutcome.CODE_MISMATCH
    return _start_setup(session, request, setup_token, csrf_token, now)


def _proof_error(outcome: ProofOutcome, *, code: bool = False) -> IdentityError:
    common = {
        ProofOutcome.BOUND: WrongBrowser("proof belongs to another browser"),
        ProofOutcome.ACCOUNT_EXISTS: AccountExists("account already exists"),
    }
    if code:
        common.update(
            {
                ProofOutcome.NOT_FOUND: CodeNotFound("login request not found"),
                ProofOutcome.EXPIRED: CodeExpired("code expired"),
                ProofOutcome.CONSUMED: CodeUsed("code already used"),
                ProofOutcome.CODE_TOO_MANY: CodeTooMany("too many code attempts"),
                ProofOutcome.CODE_MISMATCH: CodeMismatch("incorrect code"),
            }
        )
    else:
        common.update(
            {
                ProofOutcome.NOT_FOUND: LinkNotFound("proof not found"),
                ProofOutcome.EXPIRED: LinkExpired("proof expired"),
                ProofOutcome.CONSUMED: LinkUsed("proof already used"),
            }
        )
    return common.get(outcome, StoreInconsistent("proof outcome is not usable"))


def create_signup_request(
    db: Database,
    email: str,
    return_to: str = "",
    *,
    cooldown: timedelta = RESEND_COOLDOWN,
    ttl: timedelta = PROOF_TTL,
    now: datetime | None = None,
    public_signup_enabled: bool = True,
) -> SignupStart:
    """Replace pending proof authority and store one signup request."""
    if not public_signup_enabled:
        raise SignupDisabled("public workspace signup is disabled")
    normalized = normalize_email(email)
    target = validate_return_to(return_to)
    moment = _now(now)
    request_id = credentials.new_token()
    browser_binding = credentials.new_token()
    link_token = credentials.new_token()
    code = credentials.new_code()
    with db.write() as session:
        _replace_proof_authority(session, normalized, cooldown, moment)
        session.add(
            models.SignupRequest(
                id=credentials.hash_secret(request_id),
                token_hash=credentials.hash_secret(link_token),
                code_hash=credentials.hash_secret(code),
                email=normalized,
                return_to=target,
                browser_binding_hash=credentials.hash_secret(browser_binding),
                tries=0,
                consumed_at=None,
                expires_at=credentials.stamp(moment + ttl),
                created_at=credentials.stamp(moment),
            )
        )
    return SignupStart(
        request_id=request_id,
        browser_binding=browser_binding,
        link_token=link_token,
        code=code,
        email=normalized,
        return_to=target,
    )


def verify_signup_link(
    db: Database,
    token: str,
    browser_binding: str,
    *,
    now: datetime | None = None,
    public_signup_enabled: bool = True,
) -> SignupVerified:
    """Consume a browser-bound link and start one setup authority."""
    if not public_signup_enabled:
        raise SignupDisabled("public workspace signup is disabled")
    moment = _now(now)
    setup_token = credentials.new_token()
    csrf_token = credentials.new_token()
    with db.write() as session:
        setup, outcome = _consume_link(
            session,
            credentials.hash_secret(token),
            credentials.hash_secret(browser_binding),
            setup_token,
            csrf_token,
            moment,
        )
        email = setup.email if setup is not None else ""
        return_to = setup.return_to if setup is not None else ""
    if outcome is not ProofOutcome.OK or setup is None:
        raise _proof_error(outcome)
    return SignupVerified(
        setup_token=setup_token,
        csrf_token=csrf_token,
        email=email,
        return_to=return_to,
    )


def verify_signup_code(
    db: Database,
    request_id: str,
    code: str,
    browser_binding: str,
    *,
    now: datetime | None = None,
    public_signup_enabled: bool = True,
) -> SignupVerified:
    """Verify a browser-bound code, counting attempts, and start one setup."""
    if not public_signup_enabled:
        raise SignupDisabled("public workspace signup is disabled")
    moment = _now(now)
    setup_token = credentials.new_token()
    csrf_token = credentials.new_token()
    with db.write() as session:
        setup, outcome = _consume_code(
            session,
            credentials.hash_secret(request_id),
            credentials.hash_secret(code),
            credentials.hash_secret(browser_binding),
            setup_token,
            csrf_token,
            moment,
        )
        email = setup.email if setup is not None else ""
        return_to = setup.return_to if setup is not None else ""
    if outcome is not ProofOutcome.OK or setup is None:
        raise _proof_error(outcome, code=True)
    return SignupVerified(
        setup_token=setup_token,
        csrf_token=csrf_token,
        email=email,
        return_to=return_to,
    )


def read_signup_setup(
    db: Database,
    setup_token: str,
    browser_binding: str,
    *,
    now: datetime | None = None,
    public_signup_enabled: bool = True,
) -> SignupSetupView:
    """Read a live setup or a completed receipt for this browser."""
    if not public_signup_enabled:
        raise SignupDisabled("public workspace signup is disabled")
    moment = _now(now)
    with db.read() as session:
        setup = session.scalar(
            select(models.SignupSetup).where(
                models.SignupSetup.id_hash == credentials.hash_secret(setup_token)
            )
        )
        if setup is None:
            raise SetupNotFound("signup setup not found")
        if setup.browser_binding_hash != credentials.hash_secret(browser_binding):
            raise WrongBrowser("signup setup belongs to another browser")
        if setup.completed_at is None and (
            setup.revoked_at is not None
            or not credentials.is_active(setup.expires_at, moment)
        ):
            raise SetupExpired("signup setup expired")
        return _setup_view(setup)


def _setup_view(setup: models.SignupSetup) -> SignupSetupView:
    return SignupSetupView(
        id_hash=setup.id_hash,
        source_request_id=setup.source_request_id,
        email=setup.email,
        return_to=setup.return_to,
        browser_binding_hash=setup.browser_binding_hash,
        csrf_hash=setup.csrf_hash,
        expires_at=setup.expires_at,
        revoked_at=setup.revoked_at,
        completed_at=setup.completed_at,
        completed_workspace_id=setup.completed_workspace_id,
        completed_user_id=setup.completed_user_id,
        created_at=setup.created_at,
    )


def pending_signup_invitations(
    db: Database, email: str, *, now: datetime | None = None
) -> list[InvitationNotice]:
    """List live invitations that would warn this address before signup."""
    moment = _now(now)
    with db.read() as session:
        return _pending_invitations(session, email, moment)


def _pending_invitations(
    session: Session, email: str, now: datetime
) -> list[InvitationNotice]:
    rows = session.execute(
        select(models.BetaInvite, models.Workspace)
        .join(models.Workspace, models.Workspace.id == models.BetaInvite.workspace_id)
        .where(models.BetaInvite.consumed_at.is_(None))
        .order_by(models.BetaInvite.expires_at, models.BetaInvite.workspace_id)
    ).all()
    notices: list[InvitationNotice] = []
    for invite, workspace in rows:
        if not invite.email or invite.email.lower() != email.lower():
            continue
        if not invite_is_live(session, invite, workspace, now):
            continue
        notices.append(
            InvitationNotice(
                workspace_id=workspace.id,
                workspace_name=workspace.name,
                workspace_kind="personal" if workspace.kind == "personal" else "domain",
                expires_at=invite.expires_at,
            )
        )
    return notices


def complete_signup(
    db: Database,
    setup_token: str,
    browser_binding: str,
    csrf_token: str,
    name: str,
    *,
    proceed_despite_invitation: bool = False,
    now: datetime | None = None,
    public_signup_enabled: bool = True,
) -> SignupCompletion:
    """Create the personal workspace, owner and control session once."""
    if not public_signup_enabled:
        raise SignupDisabled("public workspace signup is disabled")
    moment = _now(now)
    setup_hash = credentials.hash_secret(setup_token)
    binding_hash = credentials.hash_secret(browser_binding)
    csrf_hash = credentials.hash_secret(csrf_token)
    with db.write() as session:
        setup = session.scalar(
            select(models.SignupSetup).where(models.SignupSetup.id_hash == setup_hash)
        )
        if setup is None:
            raise SetupNotFound("signup setup not found")
        if setup.browser_binding_hash != binding_hash:
            raise WrongBrowser("signup setup belongs to another browser")
        if setup.csrf_hash != csrf_hash:
            raise InvalidCSRF("invalid signup form")
        if setup.completed_at is not None:
            return SignupCompletion(
                return_to=setup.return_to,
                user_id=setup.completed_user_id or 0,
                workspace_id=setup.completed_workspace_id or 0,
                already_completed=True,
            )
        if setup.revoked_at is not None or not credentials.is_active(
            setup.expires_at, moment
        ):
            raise SetupExpired("signup setup expired")
        if _user(session, setup.email) is not None:
            raise AccountExists("account already exists")
        workspace_name = validate_workspace_name(name)
        _claim_workspace_name(session, workspace_name.key)
        if _pending_invitations(session, setup.email, moment) and (
            not proceed_despite_invitation
        ):
            raise InvitationPending("pending workspace invitation")
        host = _allocate_personal_host(session)
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name=workspace_name.display,
            owner_email=setup.email,
            host=host,
            plan="free",
            created_at=credentials.stamp(moment),
            name_key=workspace_name.key,
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        user = models.User(
            email=setup.email,
            workspace_id=workspace.id,
            created_at=credentials.stamp(moment),
        )
        session.add(user)
        session.flush()
        session_token, session_csrf = _issue_control_session(
            session, user.id, moment
        )
        updated = session.execute(
            update(models.SignupSetup)
            .where(
                models.SignupSetup.id_hash == setup.id_hash,
                models.SignupSetup.completed_at.is_(None),
            )
            .values(
                completed_at=credentials.stamp(moment),
                completed_workspace_id=workspace.id,
                completed_user_id=user.id,
            )
        ).rowcount
        if updated != 1:
            raise StoreInconsistent("signup setup completion raced another writer")
        record_history(
            session, workspace.id, user.id, "workspace_created", moment,
            detail="Self-service personal workspace",
            source="dashboard",
        )
        return SignupCompletion(
            return_to=setup.return_to,
            user_id=user.id,
            workspace_id=workspace.id,
            already_completed=False,
            session_token=session_token,
            csrf_token=session_csrf,
            result=_result(
                user, workspace, created_workspace=True, created_user=True
            ),
        )
