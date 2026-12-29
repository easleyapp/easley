"""Read and write the durable workspace audit log."""

from datetime import datetime, timedelta

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from .identity.credentials import stamp, utcnow
from .store.models import User, WorkspaceAdminEvent

FREE_AUDIT_WINDOW = timedelta(days=14)
AUDIT_PAGE_SIZE = 20
AUDIT_EXPORT_SIZE = 1000


def record_history(
    session: Session,
    workspace_id: int,
    actor_id: int,
    action: str,
    now: datetime,
    *,
    detail: str = "",
    invite_id: str | None = None,
) -> None:
    """Append an accepted action with safe detail in the caller's transaction."""
    session.add(WorkspaceAdminEvent(
        workspace_id=workspace_id,
        actor_id=actor_id,
        action=action,
        detail=detail,
        invite_id=invite_id,
        created_at=stamp(now),
    ))


def audit_page(
    session: Session, workspace_id: int, before: int, limit: int,
    *, owner_view: bool = False, now: datetime | None = None,
) -> tuple[list[tuple[WorkspaceAdminEvent, str]], int]:
    """Read one workspace's last 14 days of events in descending ID order."""
    event = WorkspaceAdminEvent
    actor = User.email
    if owner_view:
        actor = case(
            (User.workspace_id == workspace_id, User.email),
            else_="Installation administrator",
        )
    cutoff = stamp((now or utcnow()) - FREE_AUDIT_WINDOW)
    # The UTC suffix sorts after the fractional separator in RFC3339 timestamps.
    query = select(event, actor).join(User, User.id == event.actor_id).where(
        event.workspace_id == workspace_id,
        func.rtrim(event.created_at, "Z") >= cutoff.removesuffix("Z"),
    )
    if before:
        query = query.where(event.id < before)
    rows = list(session.execute(query.order_by(event.id.desc()).limit(limit + 1)).tuples())
    if len(rows) > limit:
        return rows[:limit], rows[limit - 1][0].id
    return rows, 0
