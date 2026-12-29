"""Typed SQLAlchemy mappings for the Easley core schema.

The mappings mirror the installed SQLite schema exactly: physical table and
column names, INTEGER vs TEXT affinity, primary-key membership including
composite keys, nullability and generated columns. Timestamps and other
serialized values stay as the TEXT/INTEGER values SQLite stores; they are not
converted to ``datetime`` or ``bool``. Columns declared ``INTEGER`` with a
0/1 CHECK constraint therefore remain integers.

Virtual generated columns are mapped because SQLAlchemy reflection reports them.
Primary-key columns are non-null in the ORM even where SQLite's ``PRAGMA
table_info`` omits ``NOT NULL``.
"""

from __future__ import annotations

from typing import Annotated

from sqlalchemy import (
    Computed,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for the core store."""


# Reusable column shapes. ``OptStr``/``OptInt`` express SQLite NULL-ability.
Str = Annotated[str, mapped_column(Text)]
OptStr = Annotated[str | None, mapped_column(Text)]
Int = Annotated[int, mapped_column(Integer)]
OptInt = Annotated[int | None, mapped_column(Integer)]


class Workspace(Base):
    __tablename__ = "workspaces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[Str]
    domain: Mapped[OptStr]
    name: Mapped[Str]
    owner_email: Mapped[Str]
    host: Mapped[Str]
    plan: Mapped[Str]
    created_at: Mapped[Str]
    name_key: Mapped[Str]
    app_limit: Mapped[OptInt]
    member_limit: Mapped[OptInt]
    limits_revision: Mapped[Int]

    __table_args__ = (
        UniqueConstraint("domain"),
        UniqueConstraint("host"),
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[Str]
    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"))
    created_at: Mapped[Str]

    __table_args__ = (
        UniqueConstraint("email"),
        # Installed unique index; also the target of workspace-scoped composite keys.
        UniqueConstraint("workspace_id", "id"),
    )


class RemovedMember(Base):
    __tablename__ = "removed_members"

    user_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[Int]
    removed_by_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    removed_at: Mapped[Str]

    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "user_id"], ["users.workspace_id", "users.id"]),
    )


class WorkspacePolicy(Base):
    __tablename__ = "workspace_policies"

    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"), primary_key=True)
    scope: Mapped[Str]
    join_mode: Mapped[Str]
    admitted_domain: Mapped[str | None] = mapped_column(Text, unique=True)
    custom_domains_enabled: Mapped[Int]
    revision: Mapped[Int]



class WorkspaceAdminEvent(Base):
    __tablename__ = "workspace_admin_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"))
    actor_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    action: Mapped[Str]
    detail: Mapped[Str]
    invite_id: Mapped[OptStr]
    created_at: Mapped[Str]



class AdminPassword(Base):
    __tablename__ = "admin_passwords"

    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    password_hash: Mapped[Str]
    updated_at: Mapped[Str]


class MemberPassword(Base):
    __tablename__ = "member_passwords"

    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    password_hash: Mapped[Str]
    updated_at: Mapped[Str]


class WaitlistSignup(Base):
    __tablename__ = "waitlist_signups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[Str]
    email: Mapped[Str]
    use_case: Mapped[Str]
    team_size: Mapped[Str]
    created_at: Mapped[Str]
    role: Mapped[Str]

    __table_args__ = (UniqueConstraint("email"),)


class WorkspaceAdmission(Base):
    __tablename__ = "workspace_admissions"

    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id"), primary_key=True
    )
    actor_user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    actor_email: Mapped[Str]
    waitlist_signup_id: Mapped[OptInt] = mapped_column(
        Integer, ForeignKey("waitlist_signups.id")
    )
    created_at: Mapped[Str]


class PersonalWorkspaceAdmission(Base):
    __tablename__ = "personal_workspace_admissions"

    email: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[Str]
    actor_user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    actor_email: Mapped[Str]
    waitlist_signup_id: Mapped[OptInt] = mapped_column(
        Integer, ForeignKey("waitlist_signups.id")
    )
    activated_workspace_id: Mapped[OptInt] = mapped_column(
        Integer, ForeignKey("workspaces.id")
    )
    created_at: Mapped[Str]


class BetaInvite(Base):
    __tablename__ = "beta_invites"

    token_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    email: Mapped[Str]
    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"))
    actor_user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    expires_at: Mapped[Str]
    created_at: Mapped[Str]
    consumed_at: Mapped[OptStr]


class InviteMetadata(Base):
    __tablename__ = "invite_metadata"

    token_hash: Mapped[str] = mapped_column(Text, ForeignKey("beta_invites.token_hash"), primary_key=True)
    id: Mapped[str] = mapped_column(Text, unique=True)
    issuer: Mapped[Str]
    delivery_email: Mapped[OptStr]
    revoked_at: Mapped[OptStr]



class InviteProof(Base):
    __tablename__ = "invite_proofs"

    token_hash: Mapped[str] = mapped_column(Text, ForeignKey("beta_invites.token_hash"), primary_key=True)
    email: Mapped[Str]
    browser_hash: Mapped[Str]
    code_hash: Mapped[Str]
    expires_at: Mapped[Str]
    tries: Mapped[Int]
    created_at: Mapped[Str]



class LoginRequest(Base):
    __tablename__ = "login_requests"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    token_hash: Mapped[Str]
    code_hash: Mapped[Str]
    email: Mapped[Str]
    return_to: Mapped[Str]
    oauth_request_id: Mapped[Str]
    tries: Mapped[Int]
    consumed_at: Mapped[OptStr]
    expires_at: Mapped[Str]
    created_at: Mapped[Str]

    __table_args__ = (UniqueConstraint("token_hash"),)


class SignupRequest(Base):
    __tablename__ = "signup_requests"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    token_hash: Mapped[Str]
    code_hash: Mapped[Str]
    email: Mapped[Str]
    return_to: Mapped[Str]
    browser_binding_hash: Mapped[Str]
    tries: Mapped[Int]
    consumed_at: Mapped[OptStr]
    expires_at: Mapped[Str]
    created_at: Mapped[Str]

    __table_args__ = (UniqueConstraint("token_hash"),)


class SignupSetup(Base):
    __tablename__ = "signup_setups"

    id_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    source_request_id: Mapped[Str]
    email: Mapped[Str]
    return_to: Mapped[Str]
    browser_binding_hash: Mapped[Str]
    csrf_hash: Mapped[Str]
    expires_at: Mapped[Str]
    revoked_at: Mapped[OptStr]
    completed_at: Mapped[OptStr]
    completed_workspace_id: Mapped[OptInt] = mapped_column(
        Integer, ForeignKey("workspaces.id")
    )
    completed_user_id: Mapped[OptInt] = mapped_column(Integer, ForeignKey("users.id"))
    created_at: Mapped[Str]


class PasswordResetRequest(Base):
    __tablename__ = "password_reset_requests"

    token_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE")
    )
    email: Mapped[Str]
    return_to: Mapped[Str]
    credential_fingerprint: Mapped[Str]
    expires_at: Mapped[Str]
    created_at: Mapped[Str]
    consumed_at: Mapped[OptStr]


class Session(Base):
    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    kind: Mapped[Str]
    host: Mapped[Str]
    csrf_hash: Mapped[Str]
    expires_at: Mapped[Str]
    created_at: Mapped[Str]


class OAuthClient(Base):
    __tablename__ = "oauth_clients"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    redirect_uris: Mapped[Str]
    created_at: Mapped[Str]


class OAuthRequest(Base):
    __tablename__ = "oauth_requests"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    client_id: Mapped[str] = mapped_column(
        Text, ForeignKey("oauth_clients.id")
    )
    redirect_uri: Mapped[Str]
    state: Mapped[Str]
    code_challenge: Mapped[Str]
    scope: Mapped[Str]
    resource: Mapped[Str]
    user_id: Mapped[OptInt] = mapped_column(Integer, ForeignKey("users.id"))
    expires_at: Mapped[Str]
    created_at: Mapped[Str]


class OAuthCode(Base):
    __tablename__ = "oauth_codes"

    code_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    client_id: Mapped[str] = mapped_column(
        Text, ForeignKey("oauth_clients.id")
    )
    redirect_uri: Mapped[Str]
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    resource: Mapped[Str]
    scope: Mapped[Str]
    code_challenge: Mapped[Str]
    consumed_at: Mapped[OptStr]
    expires_at: Mapped[Str]


class OAuthToken(Base):
    __tablename__ = "oauth_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[Str]
    family_id: Mapped[Str]
    kind: Mapped[Str]
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    client_id: Mapped[str] = mapped_column(
        Text, ForeignKey("oauth_clients.id")
    )
    resource: Mapped[Str]
    scope: Mapped[Str]
    expires_at: Mapped[Str]
    revoked_at: Mapped[OptStr]
    created_at: Mapped[Str]

    __table_args__ = (UniqueConstraint("token_hash"),)


class OAuthApiHandoff(Base):
    __tablename__ = "oauth_api_handoffs"

    code_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    parent_token_id: Mapped[int] = mapped_column(Integer, ForeignKey("oauth_tokens.id"))
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"))
    scope: Mapped[Str]
    consumed_at: Mapped[OptStr]
    expires_at: Mapped[Str]
    created_at: Mapped[Str]

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "user_id"],
            ["users.workspace_id", "users.id"],
        ),
    )


class OAuthApiAccessLink(Base):
    __tablename__ = "oauth_api_access_links"

    token_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("oauth_tokens.id", ondelete="CASCADE"), primary_key=True
    )
    parent_token_id: Mapped[int] = mapped_column(Integer, ForeignKey("oauth_tokens.id"))
    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"))
    created_at: Mapped[Str]



class OAuthApiAppKeyLink(Base):
    __tablename__ = "oauth_api_app_key_links"

    key_hash: Mapped[str] = mapped_column(
        Text,
        ForeignKey("app_access_keys.key_hash", ondelete="CASCADE"),
        primary_key=True,
    )
    token_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("oauth_tokens.id", ondelete="CASCADE")
    )
    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"))
    created_at: Mapped[Str]



class HandoffCode(Base):
    __tablename__ = "handoff_codes"

    code_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    host: Mapped[Str]
    path: Mapped[Str]
    browser_binding_hash: Mapped[Str]
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    consumed_at: Mapped[OptStr]
    expires_at: Mapped[Str]


class CustomDomainHandoffCode(Base):
    __tablename__ = "custom_domain_handoff_codes"

    code_hash: Mapped[str] = mapped_column(
        Text,
        ForeignKey("handoff_codes.code_hash", ondelete="CASCADE"),
        primary_key=True,
    )
    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    domain_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domains.id", ondelete="CASCADE")
    )
    group_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domain_groups.id", ondelete="CASCADE")
    )
    hostname: Mapped[Str]
    app_id: Mapped[Str]
    generation: Mapped[Int]
    created_at: Mapped[Str]


class CustomDomainSession(Base):
    __tablename__ = "custom_domain_sessions"

    session_id: Mapped[str] = mapped_column(
        Text, ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True
    )
    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    domain_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domains.id", ondelete="CASCADE")
    )
    group_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domain_groups.id", ondelete="CASCADE")
    )
    hostname: Mapped[Str]
    app_id: Mapped[Str]
    generation: Mapped[Int]
    created_at: Mapped[Str]


class CustomDomainGroup(Base):
    __tablename__ = "custom_domain_groups"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    actor_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    claim_value: Mapped[Str]
    dns_provider: Mapped[Str]
    draft_expires_at: Mapped[Str]
    verified_at: Mapped[OptStr]
    verified_by: Mapped[OptInt] = mapped_column(Integer, ForeignKey("users.id"))
    app_id: Mapped[OptStr] = mapped_column(Text, ForeignKey("apps.id"))
    intent: Mapped[Str]
    generation: Mapped[Int]
    revision: Mapped[Int]
    removed_at: Mapped[OptStr]
    cleanup_state: Mapped[Str]
    cleanup_attempts: Mapped[Int]
    cleanup_next_at: Mapped[OptStr]
    cleanup_error_code: Mapped[Str]
    cleanup_lease_owner: Mapped[Str]
    cleanup_lease_expires_at: Mapped[OptStr]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]


class CustomDomainAppSetup(Base):
    __tablename__ = "custom_domain_app_setups"

    group_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domain_groups.id", ondelete="CASCADE"), primary_key=True
    )
    provider: Mapped[Str]
    zone: Mapped[Str]
    routing_state: Mapped[Str]
    previous_cname: Mapped[Str]
    checked_at: Mapped[OptStr]
    ready_mail_generation: Mapped[Int]


class CustomDomain(Base):
    __tablename__ = "custom_domains"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    group_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domain_groups.id", ondelete="CASCADE")
    )
    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    hostname: Mapped[Str]
    role: Mapped[Str]
    verified_at: Mapped[OptStr]
    verified_by: Mapped[OptInt] = mapped_column(Integer, ForeignKey("users.id"))
    provider_hostname_id: Mapped[Str]
    provider_create_state: Mapped[Str]
    provider_create_started_at: Mapped[OptStr]
    provider_create_generation: Mapped[Int]
    provider_status: Mapped[Str]
    provider_ssl_status: Mapped[Str]
    provider_error_code: Mapped[Str]
    validation_json: Mapped[Str]
    provider_observed_at: Mapped[OptStr]
    reconcile_owner: Mapped[Str]
    reconcile_lease_expires_at: Mapped[OptStr]
    reconcile_next_at: Mapped[OptStr]
    reconcile_attempts: Mapped[Int]
    reconcile_error_code: Mapped[Str]
    serving_evidence_at: Mapped[OptStr]
    serving_evidence_generation: Mapped[Int]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]


class CustomDomainConnection(Base):
    __tablename__ = "custom_domain_connections"

    domain_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domains.id", ondelete="CASCADE"), primary_key=True
    )
    connected_generation: Mapped[Int]



class CustomDomainProbe(Base):
    __tablename__ = "custom_domain_probes"

    hostname: Mapped[str] = mapped_column(Text, primary_key=True)
    domain_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domains.id", ondelete="CASCADE")
    )
    group_id: Mapped[str] = mapped_column(
        Text, ForeignKey("custom_domain_groups.id", ondelete="CASCADE")
    )
    app_id: Mapped[Str]
    generation: Mapped[Int]
    nonce_hash: Mapped[Str]
    expires_at: Mapped[Str]
    created_at: Mapped[Str]


class CustomDomainAddReceipt(Base):
    __tablename__ = "custom_domain_add_receipts"

    workspace_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        primary_key=True,
    )
    actor_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    request_id: Mapped[str] = mapped_column(Text, primary_key=True)
    fingerprint: Mapped[Str]
    group_id: Mapped[OptStr] = mapped_column(
        Text, ForeignKey("custom_domain_groups.id", ondelete="SET NULL")
    )
    terminal_at: Mapped[OptStr]
    created_at: Mapped[Str]


class App(Base):
    __tablename__ = "apps"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"))
    creator_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    name: Mapped[Str]
    origin: Mapped[Str]
    current_version: Mapped[Int]
    digest: Mapped[Str]
    public: Mapped[Int]  # 0/1
    desired: Mapped[Str]
    state: Mapped[Str]
    control_revision: Mapped[Int]
    lifecycle_action_id: Mapped[Int]
    lifecycle_action: Mapped[Str]
    lifecycle_stage: Mapped[Str]
    lifecycle_detail: Mapped[Str]
    port: Mapped[Int]
    provider_handle: Mapped[Str]
    active_version: Mapped[Int]
    active_digest: Mapped[Str]
    active_image_id: Mapped[Str]
    active_container_id: Mapped[Str]
    observed_attempt_version: Mapped[Int]
    observed_version: Mapped[Int]
    observed_digest: Mapped[Str]
    observed_image_id: Mapped[Str]
    observed_container_id: Mapped[Str]
    runtime_outcome: Mapped[Str]
    runtime_detail: Mapped[Str]
    runtime_updated_at: Mapped[OptStr]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]
    deleted_at: Mapped[OptStr]
    delete_outcome: Mapped[Str]
    delete_detail: Mapped[Str]
    team_editing: Mapped[Int]  # 0/1


class AppRevision(Base):
    __tablename__ = "app_revisions"

    app_id: Mapped[str] = mapped_column(
        Text, ForeignKey("apps.id"), primary_key=True
    )
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    author_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    digest: Mapped[Str]
    size_bytes: Mapped[Int]
    manifest_json: Mapped[Str]
    snapshot_ref: Mapped[Str]
    source_state: Mapped[Str]
    cleaned_at: Mapped[OptStr]
    created_at: Mapped[Str]
    git_commit: Mapped[Str]
    summary: Mapped[Str]
    restored_from_version: Mapped[Int]


class AppAccessKey(Base):
    __tablename__ = "app_access_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_hash: Mapped[Str]
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE")
    )
    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    app_id: Mapped[Str]
    expires_at: Mapped[Str]
    created_at: Mapped[Str]

    __table_args__ = (UniqueConstraint("key_hash"),)


class AppActivity(Base):
    __tablename__ = "app_activity"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[Str]
    workspace_id: Mapped[Int]
    app_id: Mapped[Str]
    name: Mapped[Str]
    event: Mapped[Str]
    actor_user_id: Mapped[Int]
    actor_email: Mapped[Str]
    auth: Mapped[Str]
    method: Mapped[Str]
    path: Mapped[Str]
    status: Mapped[Int]
    duration_ms: Mapped[Int]
    bytes: Mapped[Int]
    detail: Mapped[Str]


class AppOperation(Base):
    __tablename__ = "app_operations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    app_id: Mapped[Str]
    workspace_id: Mapped[Int]
    actor_id: Mapped[Int]
    kind: Mapped[Str]
    source_version: Mapped[Int]
    control_revision: Mapped[Int]
    state: Mapped[Str]
    stage: Mapped[Str]
    detail: Mapped[Str]
    logs: Mapped[Str]
    stages: Mapped[Str]
    request_hash: Mapped[Str]
    request_fingerprint: Mapped[Str]
    request_created_at: Mapped[OptStr]
    submission_id: Mapped[Str]
    result_metadata: Mapped[Str]
    created_at: Mapped[Str]
    started_at: Mapped[OptStr]
    updated_at: Mapped[Str]
    finished_at: Mapped[OptStr]


class PublicationJournal(Base):
    __tablename__ = "publication_journal"

    operation_id: Mapped[str] = mapped_column(Text, primary_key=True)
    app_id: Mapped[Str]
    base_version: Mapped[Int]
    new_version: Mapped[Int]
    snapshot_ref: Mapped[Str]
    relative_dir: Mapped[Str]
    candidate_digest: Mapped[Str]
    manifest_json: Mapped[Str]
    state: Mapped[Str]
    request_hash: Mapped[Str]
    request_fingerprint: Mapped[Str]
    reconcile_attempts: Mapped[Int]
    next_due_at: Mapped[OptStr]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]
    git_commit: Mapped[Str]
    summary: Mapped[Str]
    restored_from_version: Mapped[Int]


class SnapshotOwnership(Base):
    __tablename__ = "snapshot_ownership"

    snapshot_ref: Mapped[str] = mapped_column(Text, primary_key=True)
    app_id: Mapped[Str]
    version: Mapped[Int]
    relative_dir: Mapped[Str]
    state: Mapped[Str]
    operation_id: Mapped[Str]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]


class SubmissionOperation(Base):
    __tablename__ = "submission_operations"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    workspace_id: Mapped[Int]
    actor_id: Mapped[Int]
    kind: Mapped[Str]
    app_id: Mapped[Str]
    mode: Mapped[Str]
    base_version: Mapped[Int]
    state: Mapped[Str]
    revision: Mapped[Int]
    request_hash: Mapped[Str]
    request_fingerprint: Mapped[Str]
    request_created_at: Mapped[OptStr]
    receipt_count: Mapped[Int]
    receipt_ttl_nanos: Mapped[Int]
    tree_metadata: Mapped[Str]
    upload_metadata: Mapped[Str]
    validation_metadata: Mapped[Str]
    reserved_bytes: Mapped[Int]
    reserved_objects: Mapped[Int]
    occupied_bytes: Mapped[Int]
    occupied_objects: Mapped[Int]
    payload_cleanup: Mapped[Str]
    cleanup_reason: Mapped[Str]
    cleanup_due_at: Mapped[OptStr]
    initial_at: Mapped[Str]
    idle_expires_at: Mapped[Str]
    absolute_expires_at: Mapped[Str]
    terminal_at: Mapped[OptStr]
    detail_expired: Mapped[Int]  # 0/1
    created_at: Mapped[Str]
    updated_at: Mapped[Str]


class SubmissionReceipt(Base):
    __tablename__ = "submission_receipts"

    operation_id: Mapped[str] = mapped_column(Text, primary_key=True)
    method: Mapped[str] = mapped_column(Text, primary_key=True)
    request_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    fingerprint: Mapped[Str]
    success: Mapped[Int]  # 0/1
    error_code: Mapped[Str]
    revision: Mapped[Int]
    result_metadata: Mapped[Str]
    created_at: Mapped[Str]
    expires_at: Mapped[Str]


class SubmissionValidation(Base):
    __tablename__ = "submission_validations"

    operation_id: Mapped[str] = mapped_column(Text, primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    success: Mapped[Int]  # 0/1
    summary: Mapped[Str]
    created_at: Mapped[Str]


class SubmissionCursor(Base):
    __tablename__ = "submission_cursors"

    handle_hash: Mapped[str] = mapped_column(Text, primary_key=True)
    operation_id: Mapped[Str]
    actor_id: Mapped[Int]
    workspace_id: Mapped[Int]
    kind: Mapped[Str]
    revision: Mapped[Int]
    cursor_position: Mapped[Str]
    expires_at: Mapped[Str]
    created_at: Mapped[Str]


class SubmissionCleanupTask(Base):
    __tablename__ = "submission_cleanup_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    operation_id: Mapped[Str]
    app_id: Mapped[Str]
    payload_ref: Mapped[Str]
    state: Mapped[Str]
    reason: Mapped[Str]
    attempts: Mapped[Int]
    reclaim_bytes: Mapped[Int]
    reclaim_objects: Mapped[Int]
    next_due_at: Mapped[OptStr]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]
    finished_at: Mapped[OptStr]


class DirectoryEntry(Base):
    __tablename__ = "directory_entries"

    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id"), primary_key=True
    )
    kind: Mapped[str] = mapped_column(Text, primary_key=True)
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[Str]
    email: Mapped[Str]
    phone: Mapped[Str]
    company_id: Mapped[OptStr]
    # Virtual generated column (not stored); present in reflected columns.
    company_kind: Mapped[OptStr] = mapped_column(
        Text, Computed("'company'", persisted=False)
    )
    revision: Mapped[Int]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]
    archived_at: Mapped[OptStr]

    __table_args__ = (
        ForeignKeyConstraint(
            ["workspace_id", "company_kind", "company_id"],
            [
                "directory_entries.workspace_id",
                "directory_entries.kind",
                "directory_entries.id",
            ],
        ),
    )


class HelpDeskTicket(Base):
    __tablename__ = "help_desk_tickets"

    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id"), primary_key=True
    )
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    subject: Mapped[Str]
    requester_id: Mapped[Str]
    requester_kind: Mapped[OptStr] = mapped_column(
        Text, Computed("'person'", persisted=False)
    )
    creator_id: Mapped[Int]
    assignee_id: Mapped[OptInt]
    status: Mapped[Str]
    revision: Mapped[Int]
    request_id: Mapped[Str]
    fingerprint: Mapped[Str]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]

    __table_args__ = (
        UniqueConstraint("workspace_id", "creator_id", "request_id"),
        ForeignKeyConstraint(
            ["workspace_id", "creator_id"],
            ["users.workspace_id", "users.id"],
        ),
        ForeignKeyConstraint(
            ["workspace_id", "assignee_id"],
            ["users.workspace_id", "users.id"],
        ),
        ForeignKeyConstraint(
            ["workspace_id", "requester_kind", "requester_id"],
            [
                "directory_entries.workspace_id",
                "directory_entries.kind",
                "directory_entries.id",
            ],
        ),
    )


class HelpDeskEntry(Base):
    __tablename__ = "help_desk_entries"

    workspace_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ticket_id: Mapped[str] = mapped_column(Text, primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    author_id: Mapped[Int]
    body: Mapped[Str]
    request_id: Mapped[OptStr]
    created_at: Mapped[Str]

    __table_args__ = (
        UniqueConstraint("workspace_id", "ticket_id", "author_id", "request_id"),
        ForeignKeyConstraint(
            ["workspace_id", "ticket_id"],
            ["help_desk_tickets.workspace_id", "help_desk_tickets.id"],
        ),
        ForeignKeyConstraint(
            ["workspace_id", "author_id"],
            ["users.workspace_id", "users.id"],
        ),
    )


class CrmDeal(Base):
    __tablename__ = "crm_deals"

    workspace_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("workspaces.id"), primary_key=True
    )
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    title: Mapped[Str]
    contact_id: Mapped[Str]
    contact_kind: Mapped[OptStr] = mapped_column(
        Text, Computed("'person'", persisted=False)
    )
    stage: Mapped[Str]
    note: Mapped[Str]
    revision: Mapped[Int]
    creator_id: Mapped[Int]
    request_id: Mapped[Str]
    fingerprint: Mapped[Str]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]

    __table_args__ = (
        UniqueConstraint("workspace_id", "creator_id", "request_id"),
        ForeignKeyConstraint(
            ["workspace_id", "creator_id"],
            ["users.workspace_id", "users.id"],
        ),
        ForeignKeyConstraint(
            ["workspace_id", "contact_kind", "contact_id"],
            [
                "directory_entries.workspace_id",
                "directory_entries.kind",
                "directory_entries.id",
            ],
        ),
    )


class Invoice(Base):
    __tablename__ = "invoices"
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "creator_id"], ["users.workspace_id", "users.id"]),
        ForeignKeyConstraint(
            ["workspace_id", "contact_kind", "contact_id"],
            ["directory_entries.workspace_id", "directory_entries.kind", "directory_entries.id"],
        ),
    )

    workspace_id: Mapped[int] = mapped_column(Integer, ForeignKey("workspaces.id"), primary_key=True)
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    creator_id: Mapped[Int]
    contact_id: Mapped[Str]
    contact_kind: Mapped[OptStr] = mapped_column(Text, Computed("'person'", persisted=False))
    request_id: Mapped[Str]
    fingerprint: Mapped[Str]
    number: Mapped[OptInt]
    currency: Mapped[Str]
    total_minor: Mapped[Int]
    items_json: Mapped[Str]
    issuer: Mapped[Str]
    payment_instructions: Mapped[Str]
    due_on: Mapped[Str]
    bill_to_name: Mapped[Str]
    bill_to_email: Mapped[Str]
    revision: Mapped[Int]
    created_at: Mapped[Str]
    updated_at: Mapped[Str]
    issued_at: Mapped[OptStr]


class InvoiceEntry(Base):
    __tablename__ = "invoice_entries"
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "invoice_id"], ["invoices.workspace_id", "invoices.id"]),
    )

    workspace_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    invoice_id: Mapped[str] = mapped_column(Text, primary_key=True)
    request_id: Mapped[str] = mapped_column(Text, primary_key=True)
    kind: Mapped[Str]
    amount_minor: Mapped[Int]
    note: Mapped[Str]
    created_at: Mapped[Str]


class InvoiceDelivery(Base):
    __tablename__ = "invoice_deliveries"
    __table_args__ = (
        ForeignKeyConstraint(["workspace_id", "invoice_id"], ["invoices.workspace_id", "invoices.id"]),
    )

    workspace_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    invoice_id: Mapped[str] = mapped_column(Text, primary_key=True)
    request_id: Mapped[str] = mapped_column(Text, primary_key=True)
    state: Mapped[Str]
    created_at: Mapped[Str]
