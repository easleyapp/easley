"""Development-only bearer identity provisioning.

The development server accepts ``DEV_TOKEN`` only when ``EASLEY_ENV=dev`` and
resolves it to the configured ``DEV_EMAIL``. The first use creates or reuses the
account: an existing account keeps its real workspace, a missing domain
workspace is created with the domain-derived host and name claim, and a new
member respects the workspace member allowance.
"""

from __future__ import annotations

import hmac
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import select

from .. import workspace_policy
from ..membership import is_removed
from ..store import models
from . import credentials
from .admin import _existing_hosts, _host_for_domain
from .signup import (
    DEFAULT_MEMBER_LIMIT,
    MemberRemoved,
    SignInResult,
    StoreInconsistent,
    UserView,
    WorkspaceView,
    _check_member_quota,
    _claim_workspace_name,
    _now,
    workspace_name_key,
)

if TYPE_CHECKING:
    from ..config import Config
    from ..store.database import Database


def matches_dev_token(config: Config, token: str) -> bool:
    """Check the configured development bearer in constant time."""
    return bool(
        config.is_dev and config.dev_token
        and hmac.compare_digest(token.encode("utf-8"), config.dev_token.encode("utf-8"))
    )


def _result(
    user: models.User,
    workspace: models.Workspace,
    *,
    created_workspace: bool,
    created_user: bool,
) -> SignInResult:
    return SignInResult(
        user=UserView(
            id=user.id,
            email=user.email,
            workspace_id=user.workspace_id,
            created_at=user.created_at,
        ),
        workspace=WorkspaceView(
            id=workspace.id,
            kind=workspace.kind,
            domain=workspace.domain or "",
            name=workspace.name,
            owner_email=workspace.owner_email,
            host=workspace.host,
            plan=workspace.plan,
            created_at=workspace.created_at,
        ),
        created_workspace=created_workspace,
        created_user=created_user,
    )


def ensure_dev_workspace_and_user(
    database: Database,
    email: str,
    domain: str,
    now: datetime | None = None,
    *,
    member_limit: int = DEFAULT_MEMBER_LIMIT,
) -> SignInResult:
    """Create or reuse the configured dev account and its actual workspace.

    An existing account is never moved. A missing domain workspace is created
    with the same host, display name and name claim as normal domain
    provisioning. The caller must already have established a dev-only request.
    """
    moment = _now(now)
    with database.write() as session:
        user = session.scalar(
            select(models.User).where(models.User.email == email)
        )
        if user is not None:
            if is_removed(session, user.id):
                raise MemberRemoved("configured dev account was removed")
            workspace = session.get(models.Workspace, user.workspace_id)
            if workspace is None:
                raise StoreInconsistent("account workspace is missing")
            return _result(
                user,
                workspace,
                created_workspace=False,
                created_user=False,
            )

        workspace = workspace_policy.workspace_for_domain(session, domain)
        created_workspace = False
        if workspace is None:
            historical = session.scalar(
                select(models.Workspace.id)
                .where(models.Workspace.domain == domain)
                .limit(1)
            )
            if historical is not None:
                raise StoreInconsistent(
                    "the configured dev domain is no longer admitted"
                )
            host = _host_for_domain(domain, _existing_hosts(session))
            key = workspace_name_key(domain)
            _claim_workspace_name(session, key)
            workspace = models.Workspace(
                kind="domain",
                domain=domain,
                name=domain,
                owner_email="",
                host=host,
                plan="free",
                created_at=credentials.stamp(moment),
                name_key=key,
                app_limit=None,
                member_limit=None,
                limits_revision=0,
            )
            session.add(workspace)
            session.flush()
            created_workspace = True

        _check_member_quota(session, workspace, email, moment, member_limit)
        user = models.User(
            email=email,
            workspace_id=workspace.id,
            created_at=credentials.stamp(moment),
        )
        session.add(user)
        session.flush()
        return _result(
            user,
            workspace,
            created_workspace=created_workspace,
            created_user=True,
        )
