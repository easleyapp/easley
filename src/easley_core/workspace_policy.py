"""Workspace admission and hosting policy, with revision-checked admin writes."""

from datetime import datetime

from sqlalchemy import and_, delete, or_, select
from sqlalchemy.orm import Session

from .audit import record_history
from .identity.credentials import is_active, stamp, utcnow
from .store import models
from .store.database import Database


class PolicyError(ValueError):
    """A workspace policy request cannot be applied."""


class PolicyConflict(PolicyError):
    """The workspace policy or affected invite count changed."""


def get_policy(session: Session, workspace: models.Workspace) -> models.WorkspacePolicy:
    """Return saved policy or derive defaults for an older or owner-created workspace."""
    policy = session.get(models.WorkspacePolicy, workspace.id)
    if policy is not None:
        return policy
    return models.WorkspacePolicy(
        workspace_id=workspace.id,
        scope="standard",
        join_mode="domain" if workspace.kind == "domain" else "email",
        admitted_domain=workspace.domain if workspace.kind == "domain" else None,
        custom_domains_enabled=1,
        revision=0,
    )


def workspace_for_domain(session: Session, domain: str) -> models.Workspace | None:
    """Resolve current exact-domain admission, including workspaces without policy rows."""
    policy = models.WorkspacePolicy
    workspace = models.Workspace
    return session.scalar(
        select(workspace)
        .outerjoin(policy, policy.workspace_id == workspace.id)
        .where(
            or_(
                and_(policy.join_mode == "domain", policy.admitted_domain == domain),
                and_(
                    policy.workspace_id.is_(None),
                    workspace.kind == "domain",
                    workspace.domain == domain,
                ),
            )
        )
    )


def domains_allowed(session: Session, workspace_id: int) -> bool:
    """Return the workspace permission independently of provider configuration."""
    permission = session.scalar(
        select(models.WorkspacePolicy.custom_domains_enabled)
        .where(models.WorkspacePolicy.workspace_id == workspace_id)
    )
    return permission is None or bool(permission)


def require_operator(
    session: Session, actor_id: int, session_id: str | None, now: datetime
) -> None:
    """Recheck administrator credentials and the caller's browser session."""
    if session.get(models.AdminPassword, actor_id) is None:
        raise PolicyError("Administrator access is required.")
    if session_id is not None:
        control = session.get(models.Session, session_id)
        if (
            control is None or control.user_id != actor_id or control.kind != "app"
            or control.host or not is_active(control.expires_at, now)
        ):
            raise PolicyError("Your administrator session is no longer available. Sign in again.")


def normalize_access(join_mode: str, admitted_domain: str | None) -> tuple[str, str | None]:
    """Validate one of the three admission modes and its exact domain."""
    if join_mode not in ("email", "link", "domain"):
        raise PolicyError("Choose how people can join this workspace.")
    if join_mode != "domain":
        return join_mode, None
    from .identity.admin import _valid_host_label
    from .identity.signup import _PERSONAL_DOMAINS

    domain = (admitted_domain or "").strip().lower()
    if (
        "." not in domain
        or len(domain.encode("utf-8")) > 253
        or not all(_valid_host_label(label) for label in domain.split("."))
        or domain in _PERSONAL_DOMAINS
    ):
        raise PolicyError("Enter a valid work email domain.")
    return join_mode, domain


def _incompatible_invites(
    session: Session, workspace_id: int, mode: str, domain: str | None, now: datetime
) -> list[tuple[models.BetaInvite, models.InviteMetadata]]:
    if mode == "link":
        return []
    invite = models.BetaInvite
    meta = models.InviteMetadata
    rows = session.execute(
        select(invite, meta).join(meta, meta.token_hash == invite.token_hash)
        .where(
            invite.workspace_id == workspace_id,
            invite.consumed_at.is_(None),
            meta.revoked_at.is_(None),
        )
    )
    return [
        (item, metadata) for item, metadata in rows
        if is_active(item.expires_at, now)
        and (not item.email or (mode == "domain" and item.email.rpartition("@")[2] != domain))
    ]


def preview_revocations(
    db: Database, workspace_id: int, join_mode: str, admitted_domain: str | None
) -> int:
    """Count pending invitations that would be revoked by an access change."""
    mode, domain = normalize_access(join_mode, admitted_domain)
    with db.read() as session:
        return len(_incompatible_invites(session, workspace_id, mode, domain, utcnow()))


def update_policy(
    db: Database,
    actor_id: int,
    workspace_id: int,
    expected_revision: int,
    *,
    session_id: str | None = None,
    join_mode: str | None = None,
    admitted_domain: str | None = None,
    custom_domains_enabled: bool | None = None,
    confirm_revocations: int | None = None,
    now: datetime | None = None,
) -> models.WorkspacePolicy:
    """Save an admin policy edit and revoke incompatible invites atomically."""
    moment = now or utcnow()
    with db.write() as session:
        require_operator(session, actor_id, session_id, moment)
        workspace = session.get(models.Workspace, workspace_id)
        if workspace is None:
            raise PolicyError("That workspace was not found.")
        policy = get_policy(session, workspace)
        if policy.scope == "operator":
            raise PolicyError("The operator workspace cannot be configured here.")
        if policy.revision != expected_revision:
            raise PolicyConflict("Workspace settings changed. Reload the page.")

        changed = False
        if join_mode is not None:
            mode, domain = normalize_access(join_mode, admitted_domain)
            if (mode, domain) != (policy.join_mode, policy.admitted_domain):
                claimed = workspace_for_domain(session, domain) if domain else None
                if claimed is not None and claimed.id != workspace_id:
                    raise PolicyError("That work email domain is already admitted.")
                incompatible = _incompatible_invites(session, workspace_id, mode, domain, moment)
                if confirm_revocations != len(incompatible):
                    raise PolicyConflict("Review the current number of invitations to revoke.")
                before = policy.admitted_domain or policy.join_mode
                previous = {"join_mode": policy.join_mode, "admitted_domain": policy.admitted_domain}
                policy.join_mode, policy.admitted_domain = mode, domain
                for invite, metadata in incompatible:
                    metadata.revoked_at = stamp(moment)
                    invite.consumed_at = stamp(moment)
                    session.execute(delete(models.InviteProof).where(
                        models.InviteProof.token_hash == invite.token_hash
                    ))
                    record_history(session, workspace_id, actor_id, "invite_revoked", moment,
                                   detail="Access policy changed", invite_id=metadata.id)
                record_history(
                    session, workspace_id, actor_id, "access_changed", moment,
                    detail=f"{before} → {domain or mode}", source="dashboard",
                    before=previous, after={"join_mode": mode, "admitted_domain": domain},
                )
                changed = True
        if (custom_domains_enabled is not None
                and custom_domains_enabled != bool(policy.custom_domains_enabled)):
            policy.custom_domains_enabled = int(custom_domains_enabled)
            record_history(
                session, workspace_id, actor_id, "hosting_changed", moment,
                detail="Custom domains enabled" if custom_domains_enabled else "Custom domains disabled",
                source="dashboard", before={"custom_domains_enabled": not custom_domains_enabled},
                after={"custom_domains_enabled": custom_domains_enabled},
            )
            changed = True
        if changed:
            policy.revision += 1
            session.add(policy)
        return policy
