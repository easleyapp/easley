"""Workspace invitations, email verification, reservations and acceptance.

Invitations reserve one member slot until they expire, are revoked, replaced or
consumed. A targeted invitation is bound to one exact claimant address; an
unrestricted link invitation admits one person after they verify their own
address. Verification binds the invite token, browser, normalized claimant
address and emailed code with a short-lived proof that stores only hashes.
Acceptance rechecks the workspace, policy, invite, proof, revocation, expiry
and membership inside the transaction that consumes both records.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .. import workspace_policy
from ..audit import record_credential_revocation
from ..membership import is_removed
from ..store import models
from ..workspace_policy import PolicyError
from . import credentials
from .login import SignIn
from .passwords import clear_member_sessions, hash_password, password_check_slot
from .signup import (
    DEFAULT_MEMBER_LIMIT,
    IdentityError,
    InvalidEmail,
    MemberLimitReached,
    MembershipConflict,
    MemberUsage,
    ProofTooSoon,
    RESEND_COOLDOWN,
    StoreInconsistent,
    _email_domain,
    _instant,
    _issue_control_session,
    _now,
    _require_personal_owner,
    _result,
    _user,
    _workspace_by_id,
    has_reservation,
    invite_is_live,
    member_usage,
    normalize_email,
)

if TYPE_CHECKING:
    from ..store.database import Database

BETA_INVITE_TTL = timedelta(days=7)
INVITE_PROOF_TTL = timedelta(minutes=15)
INVITE_CODE_ATTEMPT_LIMIT = 5


class InviteUnavailable(IdentityError):
    """The invitation is missing, expired, consumed or no longer eligible."""


class InviteEmailMismatch(InviteUnavailable):
    """The claimant address does not match the invitation restriction."""


class InviteDomainMismatch(InviteUnavailable):
    """The claimant address is outside the workspace's admitted domain."""


class InviteProofRequired(InviteUnavailable):
    """No email verification proof is available for this invitation."""


class InviteProofExpired(InviteUnavailable):
    """The email verification proof has expired."""


class InviteWrongBrowser(InviteUnavailable):
    """The email verification proof belongs to another browser binding."""


class InviteCodeMismatch(InviteUnavailable):
    """The submitted verification code does not match the stored proof."""


class InviteCodeTooMany(InviteUnavailable):
    """The verification proof reached its attempt cap."""


class NotWorkspaceMember(IdentityError):
    """The actor lacks authority to manage the invitation."""


class WorkspaceNotFound(IdentityError):
    """The invitation's workspace no longer exists."""


@dataclass(frozen=True, slots=True)
class Invite:
    """A created or readable invitation and its plaintext onboarding token."""

    token: str
    email: str
    workspace_id: int
    actor_user_id: int
    expires_at: str
    created_at: str
    invite_id: str = ""
    issuer: str = ""
    delivery_email: str = ""


@dataclass(frozen=True, slots=True)
class InviteVerification:
    """A short-lived emailed code for one browser-bound claimant address."""

    email: str
    code: str
    expires_at: str
    workspace_id: int


def normalize_invite_email(raw: str) -> str:
    """Return a lower-case address that fits an invitation and mailbox limit."""
    email = normalize_email(raw)
    if len(email) > 254 or email.index("@") > 64:
        raise InvalidEmail("invalid email address")
    return email


def _optional_email(raw: str | None) -> str | None:
    if raw is None:
        return None
    value = raw.strip()
    if value == "":
        return None
    return normalize_invite_email(value)


def _new_public_invite_id(session: Session) -> str:
    for _ in range(16):
        candidate = "inv_" + secrets.token_hex(16)
        exists = session.scalar(
            select(models.InviteMetadata.token_hash)
            .where(models.InviteMetadata.id == candidate)
            .limit(1)
        )
        if exists is None:
            return candidate
    raise StoreInconsistent("could not allocate an invitation identifier")


def _new_invite(
    session: Session,
    *,
    token: str,
    email: str,
    workspace_id: int,
    actor_id: int,
    now: datetime,
    issuer: str,
    delivery_email: str | None = None,
) -> Invite:
    token_hash = credentials.hash_secret(token)
    row = models.BetaInvite(
        token_hash=token_hash,
        email=email,
        workspace_id=workspace_id,
        actor_user_id=actor_id,
        expires_at=credentials.stamp(now + BETA_INVITE_TTL),
        created_at=credentials.stamp(now),
        consumed_at=None,
    )
    session.add(row)
    invite_id = _new_public_invite_id(session)
    session.add(
        models.InviteMetadata(
            token_hash=token_hash,
            id=invite_id,
            issuer=issuer,
            delivery_email=delivery_email,
            revoked_at=None,
        )
    )
    return Invite(
        token=token,
        email=email,
        workspace_id=workspace_id,
        actor_user_id=actor_id,
        expires_at=row.expires_at,
        created_at=row.created_at,
        invite_id=invite_id,
        issuer=issuer,
        delivery_email=delivery_email or "",
    )


def _read_invite_view(
    invite: models.BetaInvite,
    workspace: models.Workspace,
    metadata: models.InviteMetadata | None,
    *,
    token: str = "",
) -> Invite:
    inferred_issuer = (
        "owner"
        if workspace.kind == "personal" and workspace.owner_email != ""
        else "admin"
    )
    issuer = metadata.issuer if metadata is not None else inferred_issuer
    return Invite(
        token=token,
        email=invite.email,
        workspace_id=invite.workspace_id,
        actor_user_id=invite.actor_user_id,
        expires_at=invite.expires_at,
        created_at=invite.created_at,
        invite_id=metadata.id if metadata is not None else "",
        issuer=issuer,
        delivery_email=(
            metadata.delivery_email or "" if metadata is not None else ""
        ),
    )


def _reject_removed_address(session: Session, email: str) -> None:
    user = _user(session, email) if email else None
    if user is not None and is_removed(session, user.id):
        raise InviteUnavailable("invitation is unavailable")


def _require_invitable(session: Session, email: str, workspace_id: int) -> None:
    user = _user(session, email)
    if user is not None:
        if is_removed(session, user.id):
            raise InviteUnavailable("address was removed from the workspace")
        if user.workspace_id != workspace_id:
            raise MembershipConflict("address belongs to another workspace")
        if session.get(models.MemberPassword, user.id) is not None or (
            session.get(models.AdminPassword, user.id) is not None
        ):
            raise InviteUnavailable("account already has a password")


def _reserves_slot(session: Session, email: str) -> bool:
    if email == "":
        return True
    return _user(session, email) is None


def _check_quota(
    session: Session,
    workspace: models.Workspace,
    email: str,
    now: datetime,
    member_limit: int,
) -> None:
    if email and has_reservation(session, workspace, email, now):
        return
    usage = member_usage(session, workspace, now, member_limit)
    if usage.remaining == 0:
        raise MemberLimitReached(usage.limit)


def _replace_pending(
    session: Session, email: str, now: datetime, workspace_id: int | None
) -> None:
    if not email:
        return
    stamp = credentials.stamp(now)
    statement = select(models.BetaInvite).where(
        models.BetaInvite.email == email,
        models.BetaInvite.consumed_at.is_(None),
    )
    if workspace_id is not None:
        statement = statement.where(models.BetaInvite.workspace_id == workspace_id)
    for old in session.scalars(statement):
        old.consumed_at = stamp
        session.execute(
            delete(models.InviteProof).where(
                models.InviteProof.token_hash == old.token_hash
            )
        )
        metadata = session.get(models.InviteMetadata, old.token_hash)
        if metadata is not None and metadata.revoked_at is None:
            metadata.revoked_at = stamp


def _policy_claim_error(
    policy: models.WorkspacePolicy, email: str
) -> IdentityError | None:
    if policy.join_mode == "domain":
        if (
            not policy.admitted_domain
            or _email_domain(email) != policy.admitted_domain
        ):
            return InviteDomainMismatch(
                "address is outside the workspace's admitted domain"
            )
    return None


def _check_claim_allowed(
    policy: models.WorkspacePolicy,
    invite: models.BetaInvite,
    email: str,
) -> None:
    if invite.email:
        if email.lower() != invite.email.lower():
            raise InviteEmailMismatch(
                "verification address does not match the invitation"
            )
    elif policy.join_mode != "link":
        raise InviteUnavailable("invitation is unavailable")
    error = _policy_claim_error(policy, email)
    if error is not None:
        raise error


def _resolve_admin_claim(
    policy: models.WorkspacePolicy,
    email: str | None,
    delivery_email: str | None,
) -> tuple[str, str | None]:
    if policy.join_mode == "link":
        delivery = _optional_email(delivery_email)
        fallback_delivery = _optional_email(email)
        if delivery is None:
            delivery = fallback_delivery
        return "", delivery
    if not email or email.strip() == "":
        raise InvalidEmail("an invited email address is required")
    claimant = normalize_invite_email(email)
    error = _policy_claim_error(policy, claimant)
    if error is not None:
        raise error
    return claimant, _optional_email(delivery_email)


def create_admin_invite(
    db: Database,
    actor_id: int,
    workspace_id: int,
    *,
    email: str | None = None,
    delivery_email: str | None = None,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
    session_id: str | None = None,
    now: datetime | None = None,
) -> Invite:
    """Issue a policy-bound invitation as an installation administrator."""
    explicit_now = now is not None
    moment = _now(now)
    token = credentials.new_token()
    with db.write() as session:
        moment = moment if explicit_now else _now(None)
        workspace_policy.require_operator(session, actor_id, session_id, moment)
        workspace = session.get(models.Workspace, workspace_id)
        if workspace is None:
            raise WorkspaceNotFound("workspace not found")
        policy = workspace_policy.get_policy(session, workspace)
        if policy.scope == "operator":
            raise PolicyError("The operator workspace cannot be configured here.")
        claimant, delivery = _resolve_admin_claim(policy, email, delivery_email)
        if claimant:
            _require_invitable(session, claimant, workspace.id)
        if _reserves_slot(session, claimant):
            _check_quota(session, workspace, claimant, moment, member_limit)
        _replace_pending(session, claimant, moment, workspace.id)
        invite = _new_invite(
            session,
            token=token,
            email=claimant,
            workspace_id=workspace.id,
            actor_id=actor_id,
            now=moment,
            issuer="admin",
            delivery_email=delivery,
        )
        workspace_policy.record_history(
            session,
            workspace.id,
            actor_id,
            "invite_created",
            moment,
            detail="Specific email" if claimant else "Invite link",
            invite_id=invite.invite_id,
        )
        session.flush()
        return invite


def _require_member_invite_access(
    session: Session, workspace: models.Workspace, actor_id: int,
    session_id: str | None, now: datetime,
) -> models.WorkspacePolicy:
    """Check active membership and browser authority inside the writer."""
    actor = session.get(models.User, actor_id)
    policy = workspace_policy.get_policy(session, workspace)
    if (
        actor is None or actor.workspace_id != workspace.id
        or is_removed(session, actor_id) or policy.scope == "operator"
    ):
        raise NotWorkspaceMember("Invitation access is unavailable.")
    if session_id is not None:
        control = session.get(models.Session, session_id)
        if (
            control is None or control.user_id != actor_id or control.kind != "app"
            or control.host or not credentials.is_active(control.expires_at, now)
        ):
            raise NotWorkspaceMember("Sign in again to manage invitations.")
    return policy


def _pending_workspace_invite(
    session: Session, workspace: models.Workspace, policy: models.WorkspacePolicy,
    email: str, now: datetime,
) -> models.BetaInvite | None:
    """Find the live targeted invitation for an address in this workspace."""
    rows = session.scalars(select(models.BetaInvite).where(
        models.BetaInvite.workspace_id == workspace.id,
        models.BetaInvite.email == email,
        models.BetaInvite.consumed_at.is_(None),
    ))
    return next(
        (row for row in rows if invite_is_live(session, row, workspace, now, policy=policy)),
        None,
    )


def create_workspace_invite(
    db: Database,
    actor_id: int,
    workspace_id: int,
    email: str,
    *,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
    session_id: str | None = None,
    now: datetime | None = None,
) -> Invite:
    """Issue or resend a targeted invitation as an active workspace member."""
    normalized = normalize_invite_email(email)
    explicit_now = now is not None
    moment = _now(now)
    token = credentials.new_token()
    with db.write() as session:
        moment = moment if explicit_now else _now(None)
        workspace = _workspace_by_id(session, workspace_id)
        if workspace is None:
            raise WorkspaceNotFound("workspace not found")
        policy = _require_member_invite_access(session, workspace, actor_id, session_id, moment)
        owner = _require_personal_owner(session, workspace, actor_id)
        error = _policy_claim_error(policy, normalized)
        if error is not None:
            raise error
        _require_invitable(session, normalized, workspace.id)
        reserves_slot = _reserves_slot(session, normalized)
        if not owner and not reserves_slot:
            raise InviteUnavailable("That address already belongs to a workspace member.")
        pending = _pending_workspace_invite(session, workspace, policy, normalized, moment)
        if pending is not None and not owner and pending.actor_user_id != actor_id:
            raise InviteUnavailable("There is already a pending invitation for that address.")
        if reserves_slot:
            _check_quota(session, workspace, normalized, moment, member_limit)
        _replace_pending(session, normalized, moment, workspace.id)
        invite = _new_invite(
            session,
            token=token,
            email=normalized,
            workspace_id=workspace.id,
            actor_id=actor_id,
            now=moment,
            issuer="owner" if owner else "member",
        )
        workspace_policy.record_history(
            session,
            workspace.id,
            actor_id,
            "invite_created",
            moment,
            detail="Specific email",
            invite_id=invite.invite_id,
        )
        session.flush()
        return invite


def _find_invite_by_id(
    session: Session, workspace_id: int, invite_id: str
) -> tuple[models.BetaInvite, models.InviteMetadata] | None:
    row = session.execute(
        select(models.BetaInvite, models.InviteMetadata)
        .join(
            models.InviteMetadata,
            models.InviteMetadata.token_hash == models.BetaInvite.token_hash,
        )
        .where(
            models.BetaInvite.workspace_id == workspace_id,
            models.InviteMetadata.id == invite_id,
        )
    ).one_or_none()
    if row is None:
        return None
    return row[0], row[1]


def reissue_admin_invite(
    db: Database,
    actor_id: int,
    workspace_id: int,
    invite_id: str,
    *,
    session_id: str | None = None,
    now: datetime | None = None,
) -> Invite:
    """Replace one live invitation's token while retaining its reservation."""
    explicit_now = now is not None
    moment = _now(now)
    token = credentials.new_token()
    with db.write() as session:
        moment = moment if explicit_now else _now(None)
        workspace_policy.require_operator(session, actor_id, session_id, moment)
        workspace = session.get(models.Workspace, workspace_id)
        if workspace is None:
            raise WorkspaceNotFound("workspace not found")
        policy = workspace_policy.get_policy(session, workspace)
        if policy.scope == "operator":
            raise PolicyError("The operator workspace cannot be configured here.")
        found = _find_invite_by_id(session, workspace.id, invite_id)
        if found is None:
            raise InviteUnavailable("invitation is unavailable")
        old_invite, old_metadata = found
        if not invite_is_live(
            session, old_invite, workspace, moment, policy=policy
        ):
            raise InviteUnavailable("invitation is unavailable")
        old_hash = old_invite.token_hash
        old_invite.consumed_at = credentials.stamp(moment)
        session.execute(
            delete(models.InviteProof).where(
                models.InviteProof.token_hash == old_hash
            )
        )
        new_hash = credentials.hash_secret(token)
        new_row = models.BetaInvite(
            token_hash=new_hash,
            email=old_invite.email,
            workspace_id=workspace.id,
            actor_user_id=old_invite.actor_user_id,
            expires_at=credentials.stamp(moment + BETA_INVITE_TTL),
            created_at=credentials.stamp(moment),
            consumed_at=None,
        )
        session.add(new_row)
        session.flush()
        session.execute(
            update(models.InviteMetadata)
            .where(models.InviteMetadata.token_hash == old_hash)
            .values(token_hash=new_hash, revoked_at=None)
            .execution_options(synchronize_session=False)
        )
        issuer = old_metadata.issuer
        delivery = old_metadata.delivery_email
        workspace_policy.record_history(
            session,
            workspace.id,
            actor_id,
            "invite_reissued",
            moment,
            detail="Replaced invitation link",
            invite_id=invite_id,
        )
        session.flush()
        return Invite(
            token=token,
            email=new_row.email,
            workspace_id=workspace.id,
            actor_user_id=new_row.actor_user_id,
            expires_at=new_row.expires_at,
            created_at=new_row.created_at,
            invite_id=invite_id,
            issuer=issuer,
            delivery_email=delivery or "",
        )


def revoke_admin_invite(
    db: Database,
    actor_id: int,
    workspace_id: int,
    invite_id: str,
    *,
    session_id: str | None = None,
    now: datetime | None = None,
) -> None:
    """Revoke one live invitation as an installation administrator."""
    explicit_now = now is not None
    moment = _now(now)
    with db.write() as session:
        moment = moment if explicit_now else _now(None)
        workspace_policy.require_operator(session, actor_id, session_id, moment)
        workspace = session.get(models.Workspace, workspace_id)
        if workspace is None:
            raise WorkspaceNotFound("workspace not found")
        policy = workspace_policy.get_policy(session, workspace)
        if policy.scope == "operator":
            raise PolicyError("The operator workspace cannot be configured here.")
        found = _find_invite_by_id(session, workspace.id, invite_id)
        if found is None:
            raise InviteUnavailable("invitation is unavailable")
        invite, metadata = found
        if not invite_is_live(session, invite, workspace, moment, policy=policy):
            raise InviteUnavailable("invitation is unavailable")
        stamp = credentials.stamp(moment)
        invite.consumed_at = stamp
        metadata.revoked_at = stamp
        session.execute(
            delete(models.InviteProof).where(
                models.InviteProof.token_hash == invite.token_hash
            )
        )
        workspace_policy.record_history(
            session,
            workspace.id,
            actor_id,
            "invite_revoked",
            moment,
            detail="Revoked by administrator",
            invite_id=invite_id,
        )
        session.flush()


def revoke_workspace_invite(
    db: Database,
    actor_id: int,
    workspace_id: int,
    email: str,
    *,
    session_id: str | None = None,
    now: datetime | None = None,
) -> None:
    """Cancel a targeted invitation as its sender or the personal workspace owner."""
    normalized = normalize_invite_email(email)
    explicit_now = now is not None
    moment = _now(now)
    with db.write() as session:
        moment = moment if explicit_now else _now(None)
        workspace = _workspace_by_id(session, workspace_id)
        if workspace is None:
            raise WorkspaceNotFound("workspace not found")
        policy = _require_member_invite_access(session, workspace, actor_id, session_id, moment)
        match = _pending_workspace_invite(session, workspace, policy, normalized, moment)
        if match is None:
            raise InviteUnavailable("invitation is unavailable")
        if match.actor_user_id != actor_id and not _require_personal_owner(session, workspace, actor_id):
            raise NotWorkspaceMember("You can only cancel invitations you sent.")
        stamp = credentials.stamp(moment)
        match.consumed_at = stamp
        metadata = session.get(models.InviteMetadata, match.token_hash)
        if metadata is not None:
            metadata.revoked_at = stamp
        session.execute(
            delete(models.InviteProof).where(
                models.InviteProof.token_hash == match.token_hash
            )
        )
        workspace_policy.record_history(
            session,
            workspace.id,
            actor_id,
            "invite_revoked",
            moment,
            detail="Canceled from Members",
            invite_id=metadata.id if metadata is not None else None,
        )
        session.flush()


def _read_invite_row(
    session: Session,
    token_hash: str,
    now: datetime,
) -> tuple[models.BetaInvite, models.Workspace, models.InviteMetadata | None]:
    row = session.execute(
        select(models.BetaInvite, models.Workspace)
        .join(models.Workspace, models.Workspace.id == models.BetaInvite.workspace_id)
        .where(models.BetaInvite.token_hash == token_hash)
    ).one_or_none()
    if row is None:
        raise InviteUnavailable("invitation is unavailable")
    invite, workspace = row
    if not invite_is_live(session, invite, workspace, now):
        raise InviteUnavailable("invitation is unavailable")
    metadata = session.get(models.InviteMetadata, invite.token_hash)
    if invite.email:
        user = _user(session, invite.email)
        if user is not None:
            if is_removed(session, user.id):
                raise InviteUnavailable("invitation is unavailable")
            if user.workspace_id != workspace.id:
                raise InviteUnavailable("invitation is unavailable")
            if session.get(models.MemberPassword, user.id) is not None or (
                session.get(models.AdminPassword, user.id) is not None
            ):
                raise InviteUnavailable("invitation is unavailable")
    return invite, workspace, metadata


def read_beta_invite(
    db: Database, token: str, *, now: datetime | None = None
) -> Invite:
    """Read an available invitation without consuming it."""
    moment = _now(now)
    with db.read() as session:
        invite, workspace, metadata = _read_invite_row(
            session, credentials.hash_secret(token), moment
        )
        return _read_invite_view(invite, workspace, metadata, token=token)


def start_invite_verification(
    db: Database,
    token: str,
    email: str,
    browser_binding: str,
    *,
    cooldown: timedelta = RESEND_COOLDOWN,
    now: datetime | None = None,
    ttl: timedelta = INVITE_PROOF_TTL,
) -> InviteVerification:
    """Store a short-lived browser-bound code proof for one claimant address."""
    normalized = normalize_invite_email(email)
    explicit_now = now is not None
    moment = _now(now)
    token_hash = credentials.hash_secret(token)
    code = credentials.new_code()
    with db.write() as session:
        moment = moment if explicit_now else _now(None)
        _reject_removed_address(session, normalized)
        invite, workspace, _ = _read_invite_row(session, token_hash, moment)
        policy = workspace_policy.get_policy(session, workspace)
        _check_claim_allowed(policy, invite, normalized)
        stamp = credentials.stamp(moment)
        expires_at = credentials.stamp(moment + ttl)
        proof = session.get(models.InviteProof, token_hash)
        if proof is not None and cooldown > timedelta(0):
            created = _instant(proof.created_at)
            if created is not None and moment - created < cooldown:
                raise ProofTooSoon("email proof request cooldown is active")
        if proof is None:
            proof = models.InviteProof(
                token_hash=token_hash,
                email=normalized,
                browser_hash=credentials.hash_secret(browser_binding),
                code_hash=credentials.hash_secret(code),
                expires_at=expires_at,
                tries=0,
                created_at=stamp,
            )
            session.add(proof)
        else:
            proof.email = normalized
            proof.browser_hash = credentials.hash_secret(browser_binding)
            proof.code_hash = credentials.hash_secret(code)
            proof.expires_at = expires_at
            proof.tries = 0
            proof.created_at = stamp
        session.flush()
        return InviteVerification(
            email=normalized,
            code=code,
            expires_at=expires_at,
            workspace_id=workspace.id,
        )


def accept_beta_invite(
    db: Database,
    token: str,
    password: str,
    *,
    email: str,
    code: str,
    browser_binding: str,
    now: datetime | None = None,
) -> SignIn:
    """Verify the claim proof, consume the invitation and create membership."""
    explicit_now = now is not None
    moment = _now(now)
    normalized = normalize_invite_email(email)
    token_hash = credentials.hash_secret(token)
    binding_hash = credentials.hash_secret(browser_binding)
    code_hash = credentials.hash_secret(code)
    with db.read() as session:
        _read_invite_row(session, token_hash, moment)
        _reject_removed_address(session, normalized)
    with password_check_slot():
        encoded = hash_password(password)
        mismatch = False
        result: SignIn | None = None
        with db.write() as session:
            decision = moment if explicit_now else _now(None)
            invite, workspace, metadata = _read_invite_row(
                session, token_hash, decision
            )
            _reject_removed_address(session, normalized)
            policy = workspace_policy.get_policy(session, workspace)
            _check_claim_allowed(policy, invite, normalized)
            proof = session.get(models.InviteProof, token_hash)
            if proof is None:
                raise InviteProofRequired("verify your email address first")
            if proof.browser_hash != binding_hash:
                raise InviteWrongBrowser("verification belongs to another browser")
            if proof.email != normalized:
                raise InviteEmailMismatch(
                    "verification address does not match the invitation"
                )
            if not credentials.is_active(proof.expires_at, decision):
                raise InviteProofExpired("verification code expired")
            if proof.tries >= INVITE_CODE_ATTEMPT_LIMIT:
                raise InviteCodeTooMany("too many verification attempts")
            proof.tries += 1
            if not secrets.compare_digest(code_hash, proof.code_hash):
                mismatch = True
            else:
                _require_invitable(session, normalized, workspace.id)
                stamp = credentials.stamp(decision)
                user = _user(session, normalized)
                created_user = False
                if user is None:
                    user = models.User(
                        email=normalized,
                        workspace_id=workspace.id,
                        created_at=stamp,
                    )
                    session.add(user)
                    session.flush()
                    created_user = True
                elif user.workspace_id != workspace.id:
                    raise MembershipConflict("address belongs to another workspace")
                session.add(
                    models.MemberPassword(
                        user_id=user.id,
                        password_hash=encoded,
                        updated_at=stamp,
                    )
                )
                invite.consumed_at = stamp
                metadata = metadata or session.get(
                    models.InviteMetadata, token_hash
                )
                session.delete(proof)
                proofs = session.execute(
                    update(models.LoginRequest)
                    .where(
                        models.LoginRequest.email == normalized,
                        models.LoginRequest.consumed_at.is_(None),
                    )
                    .values(consumed_at=stamp)
                ).rowcount
                sessions, handoffs = clear_member_sessions(session, user.id)
                categories = [
                    category for category, count in (
                        ("proofs", proofs), ("sessions", sessions), ("handoffs", handoffs),
                    ) if count
                ]
                record_credential_revocation(session, user, user.id, decision, "first_password", categories)
                session_token, csrf_token = _issue_control_session(
                    session, user.id, decision
                )
                workspace_policy.record_history(
                    session,
                    workspace.id,
                    user.id,
                    "invite_accepted",
                    decision,
                    detail="Accepted workspace invitation",
                    invite_id=metadata.id if metadata is not None else None,
                    source="dashboard",
                )
                result = SignIn(
                    session_token=session_token,
                    csrf_token=csrf_token,
                    user_id=user.id,
                    return_to="/dashboard/",
                    login_request_id="",
                    login_request_hash="",
                    result=_result(
                        user,
                        workspace,
                        created_workspace=False,
                        created_user=created_user,
                    ),
                )
        if mismatch:
            raise InviteCodeMismatch("incorrect verification code")
        if result is None:
            raise StoreInconsistent("invitation acceptance completed without a session")
        return result


__all__ = [
    "BETA_INVITE_TTL",
    "INVITE_CODE_ATTEMPT_LIMIT",
    "INVITE_PROOF_TTL",
    "Invite",
    "InviteCodeMismatch",
    "InviteCodeTooMany",
    "InviteDomainMismatch",
    "InviteEmailMismatch",
    "InviteProofExpired",
    "InviteProofRequired",
    "InviteUnavailable",
    "InviteVerification",
    "InviteWrongBrowser",
    "MemberUsage",
    "NotWorkspaceMember",
    "WorkspaceNotFound",
    "accept_beta_invite",
    "create_admin_invite",
    "create_workspace_invite",
    "has_reservation",
    "member_usage",
    "normalize_invite_email",
    "read_beta_invite",
    "reissue_admin_invite",
    "revoke_admin_invite",
    "revoke_workspace_invite",
    "start_invite_verification",
]
