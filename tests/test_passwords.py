import pytest
from sqlalchemy import select

from easley_core.audit import project_history
from easley_core.identity import credentials, invites, passwords
from easley_core.identity.signup import DEFAULT_MEMBER_LIMIT, member_usage
from easley_core.store import models
from easley_core.store.database import Database

NOW = credentials.utcnow()


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "core.sqlite", initialize=True)
    try:
        yield database
    finally:
        database.close()


def _seed_account(db, email="admin@example.com", *, admin=False, workspace_id=None):
    encoded = passwords.hash_password("correct horse battery staple")
    with db.write() as session:
        if workspace_id is None:
            workspace = models.Workspace(
                kind="domain",
                domain="example.com",
                name="example.com",
                owner_email="",
                host="example.easley.app",
                plan="free",
                created_at=credentials.stamp(NOW),
                name_key="example.com",
                app_limit=None,
                member_limit=None,
                limits_revision=0,
            )
            session.add(workspace)
            session.flush()
            workspace_id = workspace.id
        user = models.User(
            email=email,
            workspace_id=workspace_id,
            created_at=credentials.stamp(NOW),
        )
        session.add(user)
        session.flush()
        if admin:
            session.add(
                models.AdminPassword(
                    user_id=user.id,
                    password_hash=encoded,
                    updated_at=credentials.stamp(NOW),
                )
            )
        else:
            session.add(
                models.MemberPassword(
                    user_id=user.id,
                    password_hash=encoded,
                    updated_at=credentials.stamp(NOW),
                )
            )
        return workspace_id, user.id


def test_password_hash_rejects_wrong_passwords_and_out_of_policy_encodings():
    encoded = passwords.hash_password("correct horse battery staple")
    assert encoded.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert passwords.verify_password(encoded, "correct horse battery staple")
    assert not passwords.verify_password(encoded, "wrong password")
    salt, key = encoded.split("$")[4:6]
    for malformed in (
        "",
        "$argon2i$v=19$m=19456,t=2,p=1$" + salt + "$" + key,
        "$argon2id$v=18$m=19456,t=2,p=1$" + salt + "$" + key,
        "$argon2id$v=19$m=1073741824,t=2,p=1$" + salt + "$" + key,
        "$argon2id$v=19$m=19456,t=1000,p=1$" + salt + "$" + key,
        "$argon2id$v=19$m=19456,m=19456,t=2,p=1$" + salt + "$" + key,
        "$argon2id$v=19$m=19456,t=2,p=1$" + salt + "$" + key + "=",
        "$argon2id$v=19$m=19456,t=2,p=1$AAAA$" + key,
    ):
        assert not passwords.verify_password(malformed, "correct horse battery staple")


def test_admin_password_sign_in_rechecks_the_hash_inside_the_session_write(
    db, monkeypatch
):
    workspace_id, user_id = _seed_account(db, admin=True)
    signed_in = passwords.sign_in_with_admin_password(
        db,
        "admin@example.com",
        "correct horse battery staple",
        is_admin={"admin@example.com"},
        now=NOW,
    )
    with db.read() as session:
        stored = session.get(
            models.Session, credentials.hash_secret(signed_in.session_token)
        )
        assert stored is not None
        assert stored.user_id == user_id
        assert stored.kind == "app"
        assert stored.csrf_hash == credentials.hash_secret(signed_in.csrf_token)
        assert stored.id != signed_in.session_token

    verify = passwords.verify_password

    def reset_during_verification(encoded, plain):
        with db.write() as session:
            row = session.get(models.AdminPassword, user_id)
            row.password_hash = passwords.hash_password("replacement operator password")
        return True

    monkeypatch.setattr(passwords, "verify_password", reset_during_verification)
    with pytest.raises(passwords.PasswordLoginFailed):
        passwords.sign_in_with_admin_password(
            db,
            "admin@example.com",
            "correct horse battery staple",
            is_admin={"admin@example.com"},
            now=NOW,
        )
    monkeypatch.setattr(passwords, "verify_password", verify)
    with db.read() as session:
        assert (
            len(
                session.scalars(
                    select(models.Session).where(models.Session.user_id == user_id)
                ).all()
            )
            == 1
        )
    assert passwords.sign_in_with_admin_password(
        db,
        "admin@example.com",
        "replacement operator password",
        is_admin={"admin@example.com"},
        now=NOW,
    ).user_id == user_id


def test_password_reset_revokes_every_listed_credential_without_auto_login(db):
    workspace_id, user_id = _seed_account(db, "member@example.com")
    _, other_id = _seed_account(
        db, "other@example.com", workspace_id=workspace_id
    )
    stamp = credentials.stamp(NOW)
    expires = credentials.stamp(NOW.replace(year=NOW.year + 1))
    with db.write() as session:
        session.add(
            models.OAuthClient(id="client", redirect_uris="[]", created_at=stamp)
        )
        session.add_all(
            [
                models.Session(
                    id="member-session",
                    user_id=user_id,
                    kind="app",
                    host="",
                    csrf_hash="csrf",
                    expires_at=expires,
                    created_at=stamp,
                ),
                models.Session(
                    id="other-session",
                    user_id=other_id,
                    kind="app",
                    host="",
                    csrf_hash="csrf",
                    expires_at=expires,
                    created_at=stamp,
                ),
                models.LoginRequest(
                    id="login",
                    token_hash="login-token",
                    code_hash="login-code",
                    email="member@example.com",
                    return_to="",
                    oauth_request_id="",
                    tries=0,
                    consumed_at=None,
                    expires_at=expires,
                    created_at=stamp,
                ),
                models.SignupRequest(
                    id="signup",
                    token_hash="signup-token",
                    code_hash="signup-code",
                    email="member@example.com",
                    return_to="",
                    browser_binding_hash="binding",
                    tries=0,
                    consumed_at=None,
                    expires_at=expires,
                    created_at=stamp,
                ),
                models.SignupSetup(
                    id_hash="setup",
                    source_request_id="",
                    email="member@example.com",
                    return_to="",
                    browser_binding_hash="binding",
                    csrf_hash="csrf",
                    expires_at=expires,
                    revoked_at=None,
                    completed_at=None,
                    completed_workspace_id=None,
                    completed_user_id=None,
                    created_at=stamp,
                ),
                models.HandoffCode(
                    code_hash="handoff",
                    host="",
                    path="/",
                    browser_binding_hash="binding",
                    user_id=user_id,
                    consumed_at=None,
                    expires_at=expires,
                ),
                models.OAuthToken(
                    token_hash="member-token",
                    family_id="member-family",
                    kind="access",
                    user_id=user_id,
                    client_id="client",
                    resource="",
                    scope="",
                    expires_at=expires,
                    revoked_at=None,
                    created_at=stamp,
                ),
                models.OAuthToken(
                    token_hash="other-token",
                    family_id="other-family",
                    kind="access",
                    user_id=other_id,
                    client_id="client",
                    resource="",
                    scope="",
                    expires_at=expires,
                    revoked_at=None,
                    created_at=stamp,
                ),
                models.OAuthCode(
                    code_hash="oauth-code",
                    client_id="client",
                    redirect_uri="",
                    user_id=user_id,
                    resource="",
                    scope="",
                    code_challenge="",
                    consumed_at=None,
                    expires_at=expires,
                ),
                models.OAuthRequest(
                    id="oauth-request",
                    client_id="client",
                    redirect_uri="",
                    state="",
                    code_challenge="",
                    scope="",
                    resource="",
                    user_id=user_id,
                    expires_at=expires,
                    created_at=stamp,
                ),
                models.AppAccessKey(
                    key_hash="member-key",
                    user_id=user_id,
                    workspace_id=workspace_id,
                    app_id="app_1",
                    expires_at=expires,
                    created_at=stamp,
                ),
                models.AppAccessKey(
                    key_hash="other-key",
                    user_id=other_id,
                    workspace_id=workspace_id,
                    app_id="app_1",
                    expires_at=expires,
                    created_at=stamp,
                ),
            ]
        )

    delivery = passwords.start_password_reset(
        db, "member@example.com", "/dashboard/", now=NOW
    )
    assert delivery is not None
    view = passwords.password_reset_request(db, delivery.token, now=NOW)
    assert (view.email, view.return_to) == ("member@example.com", "/dashboard/")
    assert (
        passwords.complete_password_reset(
            db, delivery.token, "reset member password", now=NOW
        ).user_id
        == user_id
    )

    with db.read() as session:
        encoded = session.get(models.MemberPassword, user_id).password_hash
        assert passwords.verify_password(encoded, "reset member password")
        assert not passwords.verify_password(encoded, "correct horse battery staple")
        assert session.get(models.Session, "member-session") is None
        assert session.get(models.Session, "other-session") is not None
        assert session.get(models.LoginRequest, "login").consumed_at is not None
        assert session.get(models.SignupRequest, "signup").consumed_at is not None
        assert session.get(models.SignupSetup, "setup").revoked_at is not None
        assert session.get(models.HandoffCode, "handoff") is None
        assert session.get(models.OAuthCode, "oauth-code") is None
        assert session.get(models.OAuthRequest, "oauth-request") is None
        member_token = session.scalar(
            select(models.OAuthToken).where(
                models.OAuthToken.token_hash == "member-token"
            )
        )
        other_token = session.scalar(
            select(models.OAuthToken).where(
                models.OAuthToken.token_hash == "other-token"
            )
        )
        assert member_token.revoked_at is not None
        assert other_token.revoked_at is None
        assert (
            session.scalar(
                select(models.AppAccessKey).where(
                    models.AppAccessKey.key_hash == "member-key"
                )
            )
            is None
        )
        assert (
            session.scalar(
                select(models.AppAccessKey).where(
                    models.AppAccessKey.key_hash == "other-key"
                )
            )
            is not None
        )
        assert session.get(models.PasswordResetRequest, view.token_hash).consumed_at
        assert session.scalars(
            select(models.Session).where(models.Session.user_id == user_id)
        ).all() == []

    with pytest.raises(passwords.PasswordResetUnavailable):
        passwords.complete_password_reset(
            db, delivery.token, "another reset password", now=NOW
        )
    with db.read() as session:
        events = session.scalars(select(models.WorkspaceAdminEvent).order_by(
            models.WorkspaceAdminEvent.id,
        )).all()
        assert [event.action for event in events] == [
            "member_password_reset", "member_credentials_revoked",
        ]
        assert all(delivery.token not in event.detail for event in events)
        revoked = project_history(events[-1], "member@example.com")
        assert revoked["subject_user_id"] == user_id
        assert set(revoked["credential_categories"]) == {
            "sessions", "handoffs", "proofs", "oauth_grants", "app_keys",
        }


def test_password_audit_keeps_failed_subject_separate_from_actor(db):
    workspace_id, user_id = _seed_account(db, "member@example.com")
    for email in ("member@example.com", "unknown@example.com"):
        with pytest.raises(passwords.PasswordLoginFailed, match="invalid password sign-in"):
            passwords.sign_in_with_member_password(db, email, "wrong password", now=NOW)
    passwords.sign_in_with_member_password(db, "member@example.com", "correct horse battery staple", now=NOW)
    with db.read() as session:
        events = session.scalars(select(models.WorkspaceAdminEvent).where(
            models.WorkspaceAdminEvent.workspace_id == workspace_id,
        ).order_by(models.WorkspaceAdminEvent.id)).all()
        failure, success = [project_history(event, "member@example.com") for event in events]
    assert failure["action"] == success["action"] == "sign_in"
    assert failure["method"] == success["method"] == "member_password"
    assert failure["actor_type"] == "unauthenticated"
    assert failure["actor_id"] is failure["actor_email"] is None
    assert failure["subject_user_id"] == user_id and failure["outcome"] == "failed"
    assert success["actor_id"] == user_id and success["outcome"] == "completed"


def test_workspace_invites_reserve_quota_and_accept_after_a_limit_reduction(db):
    with db.write() as session:
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name="Owner workspace",
            owner_email="owner@example.com",
            host="owner.easley.app",
            plan="free",
            created_at=credentials.stamp(NOW),
            name_key="owner workspace",
            app_limit=None,
            member_limit=3,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        owner = models.User(
            email="owner@example.com",
            workspace_id=workspace.id,
            created_at=credentials.stamp(NOW),
        )
        session.add(owner)
        session.flush()
        workspace_id, owner_id = workspace.id, owner.id

    first = invites.create_workspace_invite(
        db, owner_id, workspace_id, "one@example.com", now=NOW
    )
    second = invites.create_workspace_invite(
        db, owner_id, workspace_id, "two@example.com", now=NOW
    )
    with db.read() as session:
        workspace = session.get(models.Workspace, workspace_id)
        usage = member_usage(session, workspace, NOW, DEFAULT_MEMBER_LIMIT)
        assert (usage.limit, usage.members, usage.pending, usage.remaining) == (
            3,
            1,
            2,
            0,
        )

    invites.revoke_workspace_invite(
        db, owner_id, workspace_id, "two@example.com", now=NOW
    )
    with db.read() as session:
        workspace = session.get(models.Workspace, workspace_id)
        usage = member_usage(session, workspace, NOW, DEFAULT_MEMBER_LIMIT)
        assert (usage.pending, usage.remaining) == (1, 1)
    second = invites.create_workspace_invite(
        db, owner_id, workspace_id, "two@example.com", now=NOW
    )

    with db.write() as session:
        session.get(models.Workspace, workspace_id).member_limit = 1

    with pytest.raises(invites.InviteEmailMismatch):
        invites.start_invite_verification(
            db, first.token, "forwarded@example.com", "first-browser", now=NOW
        )
    first_proof = invites.start_invite_verification(
        db, first.token, first.email, "first-browser", now=NOW
    )
    second_proof = invites.start_invite_verification(
        db, second.token, second.email, "second-browser", now=NOW
    )
    with pytest.raises(invites.InviteWrongBrowser):
        invites.accept_beta_invite(
            db, first.token, "one member password", email=first.email,
            code=first_proof.code, browser_binding="other-browser", now=NOW,
        )
    one = invites.accept_beta_invite(
        db, first.token, "one member password", email=first.email,
        code=first_proof.code, browser_binding="first-browser", now=NOW,
    )
    later = NOW + invites.INVITE_PROOF_TTL
    with pytest.raises(invites.InviteProofExpired):
        invites.accept_beta_invite(
            db, second.token, "two member password", email=second.email,
            code=second_proof.code, browser_binding="second-browser", now=later,
        )
    second_proof = invites.start_invite_verification(
        db, second.token, second.email, "second-browser", now=later
    )
    two = invites.accept_beta_invite(
        db, second.token, "two member password", email=second.email,
        code=second_proof.code, browser_binding="second-browser", now=later,
    )
    assert one.user_id != two.user_id
    with db.read() as session:
        assert session.get(
            models.BetaInvite, credentials.hash_secret(first.token)
        ).consumed_at is not None
        for user_id, password in (
            (one.user_id, "one member password"),
            (two.user_id, "two member password"),
        ):
            encoded = session.get(models.MemberPassword, user_id).password_hash
            assert passwords.verify_password(encoded, password)
            assert session.get(models.Session, credentials.hash_secret(
                one.session_token if user_id == one.user_id else two.session_token
            )) is not None
        workspace = session.get(models.Workspace, workspace_id)
        usage = member_usage(session, workspace, later, DEFAULT_MEMBER_LIMIT)
        assert (usage.limit, usage.members, usage.pending, usage.remaining) == (
            1,
            3,
            0,
            0,
        )

    with pytest.raises(invites.MemberLimitReached):
        invites.create_workspace_invite(
            db, owner_id, workspace_id, "three@example.com", now=later
        )
