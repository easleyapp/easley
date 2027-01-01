"""Remove workspace access while preserving account and app history."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from .store import models
from .store.database import Database


def is_removed(session: Session, user_id: int) -> bool:
    """Return whether this account's workspace access has been removed."""
    return session.get(models.RemovedMember, user_id) is not None


def active_member_condition(user_id_column) -> ColumnElement[bool]:
    """Exclude removed accounts from a membership query."""
    return ~select(models.RemovedMember.user_id).where(
        models.RemovedMember.user_id == user_id_column,
    ).exists()


class RemovalNotFound(ValueError):
    """The workspace member cannot be found."""


class RemovalForbidden(ValueError):
    """The caller or target is not eligible for removal."""


class RemovalConflict(ValueError):
    """The app list or recipient changed after confirmation."""


@dataclass(frozen=True, slots=True)
class RemovalPreview:
    member_email: str
    workspace_name: str
    apps: list[tuple[str, str]]
    recipients: list[tuple[int, str]]
    default_recipient_id: int | None


def app_handover_digest(app_ids: Sequence[str]) -> str:
    """Bind confirmation to the app IDs shown on the page."""
    return sha256("\n".join(sorted(app_ids)).encode()).hexdigest()


def _default_recipient(
    session: Session, workspace: models.Workspace, actor_id: int,
) -> int | None:
    actor = session.get(models.User, actor_id)
    if actor is not None and actor.workspace_id == workspace.id:
        return actor_id
    if not workspace.owner_email:
        return None
    return session.scalar(select(models.User.id).where(
        models.User.workspace_id == workspace.id,
        models.User.email == workspace.owner_email,
        active_member_condition(models.User.id),
    ))


def _authorize_removal(
    session: Session, workspace_id: int, member_id: int, actor_id: int, session_id: str,
    is_admin: Callable[[str], bool], now: datetime,
) -> tuple[models.Workspace, models.User]:
    from . import workspace_policy

    actor = session.get(models.User, actor_id)
    if actor is None or is_removed(session, actor_id) or not is_admin(actor.email):
        raise RemovalForbidden("Only an installation administrator can remove members.")
    try:
        workspace_policy.require_operator(session, actor_id, session_id, now)
    except workspace_policy.PolicyError as exc:
        raise RemovalForbidden("Sign in as an installation administrator.") from exc
    workspace = session.get(models.Workspace, workspace_id)
    member = session.get(models.User, member_id)
    if workspace is None or member is None or member.workspace_id != workspace_id:
        raise RemovalNotFound("Member not found.")
    if workspace_policy.get_policy(session, workspace).scope == "operator":
        raise RemovalNotFound("Member not found.")
    if member.email.casefold() == workspace.owner_email.casefold() or is_admin(member.email):
        raise RemovalForbidden("This member cannot be removed.")
    return workspace, member


def preview_removal(
    db: Database, workspace_id: int, member_id: int, *, actor_id: int, session_id: str,
    is_admin: Callable[[str], bool],
) -> RemovalPreview:
    """Read the app handover and eligible recipients for the confirmation."""
    from .apps.catalog import member_app_ids
    from .identity.credentials import utcnow

    with db.read() as session:
        workspace, member = _authorize_removal(
            session, workspace_id, member_id, actor_id, session_id, is_admin, utcnow(),
        )
        if is_removed(session, member_id):
            raise RemovalNotFound("Member not found.")
        app_ids = member_app_ids(session, workspace_id, member_id)
        apps = list(session.execute(
            select(models.App.id, models.App.name)
            .where(models.App.id.in_(app_ids))
            .order_by(models.App.name, models.App.id)
        ).tuples())
        recipients = []
        default = None
        if apps:
            recipients = list(session.execute(
                select(models.User.id, models.User.email)
                .where(
                    models.User.workspace_id == workspace_id,
                    models.User.id != member_id,
                    active_member_condition(models.User.id),
                )
                .order_by(models.User.email)
            ).tuples())
            default = _default_recipient(session, workspace, actor_id)
        return RemovalPreview(member.email, workspace.name, apps, recipients, default)


def remove_member(
    db: Database, workspace_id: int, member_id: int, *, actor_id: int, session_id: str,
    is_admin: Callable[[str], bool], recipient_id: int | None,
    expected_apps: str,
) -> bool:
    """Transfer apps, revoke access and record removal in one transaction."""
    from .apps import catalog
    from .audit import record_credential_revocation, record_history
    from .identity.credentials import is_active, stamp, utcnow
    from .identity.passwords import revoke_member_credentials

    with db.write() as session:
        now = utcnow()
        workspace, member = _authorize_removal(
            session, workspace_id, member_id, actor_id, session_id, is_admin, now,
        )
        if is_removed(session, member_id):
            return False
        app_ids = catalog.member_app_ids(session, workspace_id, member_id)
        if expected_apps != app_handover_digest(app_ids):
            raise RemovalConflict("The member’s apps changed. Review the list and try again.")
        if app_ids:
            recipient = session.get(models.User, recipient_id) if recipient_id is not None else None
            default = _default_recipient(session, workspace, actor_id)
            if (
                recipient is None or recipient.id == member_id
                or recipient.workspace_id != workspace_id or is_removed(session, recipient.id)
                or (default is not None and recipient.id != default)
            ):
                raise RemovalConflict("Choose an active workspace member to receive the apps.")
            try:
                catalog.transfer_member_apps(session, workspace_id, member_id, recipient.id, now)
            except catalog.CatalogError as exc:
                raise RemovalConflict(str(exc)) from exc
            for app_id in app_ids:
                record_history(
                    session, workspace_id, actor_id, "app_creator_changed", now,
                    detail=f"{app_id}: {member.email} → {recipient.email}",
                )

        catalog.fence_member_submissions(session, workspace_id, member_id, now)
        timestamp = stamp(now)
        categories = revoke_member_credentials(session, member_id, member.email, now)
        record_credential_revocation(session, member, actor_id, now, "member_removed", categories)
        session.execute(delete(models.MemberPassword).where(models.MemberPassword.user_id == member_id))
        session.execute(delete(models.InviteProof).where(models.InviteProof.email == member.email))
        for invite in session.scalars(
            select(models.BetaInvite)
            .outerjoin(models.InviteMetadata, models.InviteMetadata.token_hash == models.BetaInvite.token_hash)
            .where(
                models.BetaInvite.workspace_id == workspace_id,
                models.BetaInvite.consumed_at.is_(None),
                or_(
                    models.BetaInvite.email == member.email,
                    (models.BetaInvite.actor_user_id == member_id)
                    & (models.InviteMetadata.issuer == "member"),
                ),
            )
        ):
            if not is_active(invite.expires_at, now):
                continue
            invite.consumed_at = timestamp
            session.execute(delete(models.InviteProof).where(
                models.InviteProof.token_hash == invite.token_hash,
            ))
            metadata = session.get(models.InviteMetadata, invite.token_hash)
            if metadata is not None:
                metadata.revoked_at = timestamp
            record_history(
                session, workspace_id, actor_id, "invite_revoked", now,
                detail="Member removed", invite_id=metadata.id if metadata is not None else None,
            )
        session.add(models.RemovedMember(
            user_id=member_id, workspace_id=workspace_id, removed_by_id=actor_id, removed_at=timestamp,
        ))
        record_history(
            session, workspace_id, actor_id, "member_removed", now, detail=member.email,
            source="dashboard", subject_user_id=member_id,
        )
    return True
