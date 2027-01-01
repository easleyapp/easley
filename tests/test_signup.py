from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from easley_core.audit import project_history
from easley_core.identity import login, signup
from easley_core.identity.credentials import hash_secret, stamp
from easley_core.store import models
from easley_core.store.database import Database

BASE = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "core.db", initialize=True)
    yield database
    database.close()


def count(db, model):
    with db.read() as session:
        return session.scalar(select(func.count()).select_from(model))


def seed_workspace(
    db,
    *,
    kind="domain",
    domain="example.com",
    name=None,
    owner_email="",
    host="example",
    member_limit=None,
):
    display = name or domain or "Personal"
    with db.write() as session:
        workspace = models.Workspace(
            kind=kind,
            domain=domain,
            name=display,
            owner_email=owner_email,
            host=host,
            plan="free",
            created_at=stamp(BASE),
            name_key=signup.workspace_name_key(display),
            app_limit=None,
            member_limit=member_limit,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        return workspace.id


def seed_user(db, workspace_id, email):
    with db.write() as session:
        user = models.User(
            email=email, workspace_id=workspace_id, created_at=stamp(BASE)
        )
        session.add(user)
        session.flush()
        return user.id


def seed_invite(db, workspace_id, email, actor_id, *, expires=None):
    with db.write() as session:
        session.add(
            models.BetaInvite(
                token_hash=hash_secret("invite:" + email),
                email=email,
                workspace_id=workspace_id,
                actor_user_id=actor_id,
                expires_at=stamp(expires or BASE + timedelta(days=7)),
                created_at=stamp(BASE),
                consumed_at=None,
            )
        )


def seed_admission(db, email, name, actor_id, actor_email):
    with db.write() as session:
        session.add(
            models.PersonalWorkspaceAdmission(
                email=email,
                name=name,
                actor_user_id=actor_id,
                actor_email=actor_email,
                waitlist_signup_id=None,
                activated_workspace_id=None,
                created_at=stamp(BASE),
            )
        )


def test_signup_proof_is_single_use_and_shares_cooldown_with_login(db):
    workspace_id = seed_workspace(db)
    seed_user(db, workspace_id, "owner@example.com")

    start = signup.create_signup_request(
        db, "New@Example.com", "/dashboard/", now=BASE
    )
    assert start.email == "new@example.com"

    with pytest.raises(signup.ProofTooSoon):
        login.start_login(
            db, "new@example.com", now=BASE + timedelta(seconds=30)
        )

    verified = signup.verify_signup_link(
        db, start.link_token, start.browser_binding, now=BASE + timedelta(seconds=31)
    )
    with pytest.raises(signup.LinkUsed):
        signup.verify_signup_link(
            db,
            start.link_token,
            start.browser_binding,
            now=BASE + timedelta(seconds=32),
        )

    with pytest.raises(signup.SignupDisabled):
        signup.complete_signup(
            db, verified.setup_token, start.browser_binding, verified.csrf_token,
            "Acme Team", now=BASE + timedelta(seconds=45), public_signup_enabled=False,
        )
    assert count(db, models.Workspace) == 1
    assert count(db, models.Session) == 0

    completion = signup.complete_signup(
        db,
        verified.setup_token,
        start.browser_binding,
        verified.csrf_token,
        "Acme Team",
        now=BASE + timedelta(minutes=1),
    )
    assert completion.already_completed is False
    assert completion.session_token
    assert completion.result is not None
    assert completion.result.workspace.kind == "personal"
    assert completion.result.workspace.name == "Acme Team"
    assert count(db, models.Session) == 1

    replay = signup.complete_signup(
        db,
        verified.setup_token,
        start.browser_binding,
        verified.csrf_token,
        "Changed Name",
        now=BASE + timedelta(minutes=2),
    )
    assert replay.already_completed is True
    assert replay.session_token is None
    assert replay.workspace_id == completion.workspace_id
    assert count(db, models.User) == 2
    assert count(db, models.Session) == 1
    assert count(db, models.Workspace) == 2


def test_signup_setup_race_creates_one_account_and_one_session(db):
    start = signup.create_signup_request(db, "race@example.com", now=BASE)
    verified = signup.verify_signup_link(
        db, start.link_token, start.browser_binding, now=BASE
    )
    outcomes = []

    def complete(tag):
        try:
            completion = signup.complete_signup(
                db,
                verified.setup_token,
                start.browser_binding,
                verified.csrf_token,
                "Race Team",
                now=BASE + timedelta(minutes=1),
            )
            outcomes.append(("completed", completion.already_completed))
        except Exception as exc:  # pragma: no cover - asserted below
            outcomes.append(("error", exc))

    import threading

    workers = [threading.Thread(target=complete, args=(tag,)) for tag in (1, 2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=10)
    assert all(not worker.is_alive() for worker in workers)

    assert sorted(outcomes) == [("completed", False), ("completed", True)]
    assert count(db, models.Workspace) == 1
    assert count(db, models.User) == 1
    assert count(db, models.Session) == 1


def test_pending_invitation_needs_explicit_choice_and_existing_account_is_refused(db):
    workspace_id = seed_workspace(db)
    owner_id = seed_user(db, workspace_id, "owner@example.com")
    seed_invite(db, workspace_id, "invitee@example.com", owner_id)

    start = signup.create_signup_request(db, "invitee@example.com", now=BASE)
    verified = signup.verify_signup_link(
        db, start.link_token, start.browser_binding, now=BASE
    )
    notices = signup.pending_signup_invitations(
        db, "invitee@example.com", now=BASE
    )
    assert len(notices) == 1
    assert notices[0].workspace_id == workspace_id

    with pytest.raises(signup.InvitationPending):
        signup.complete_signup(
            db,
            verified.setup_token,
            start.browser_binding,
            verified.csrf_token,
            "Invited Person",
            now=BASE + timedelta(minutes=1),
        )
    assert count(db, models.Workspace) == 1
    assert count(db, models.Session) == 0

    completion = signup.complete_signup(
        db,
        verified.setup_token,
        start.browser_binding,
        verified.csrf_token,
        "Invited Person",
        proceed_despite_invitation=True,
        now=BASE + timedelta(minutes=2),
    )
    assert completion.already_completed is False
    assert count(db, models.Workspace) == 2
    assert count(db, models.User) == 2
    assert count(db, models.Session) == 1

    seed_user(db, workspace_id, "member@example.com")
    existing = signup.create_signup_request(
        db, "member@example.com", now=BASE + timedelta(minutes=3)
    )
    with pytest.raises(signup.AccountExists):
        signup.verify_signup_code(
            db,
            existing.request_id,
            existing.code,
            existing.browser_binding,
            now=BASE + timedelta(minutes=3),
        )
    with db.read() as session:
        setups = session.scalar(
            select(func.count())
            .select_from(models.SignupSetup)
            .where(models.SignupSetup.email == "member@example.com")
        )
    assert setups == 0


def test_login_honours_reservations_and_activates_operator_approvals(db):
    workspace_id = seed_workspace(db, member_limit=1)
    owner_id = seed_user(db, workspace_id, "owner@example.com")

    with pytest.raises(signup.MemberLimitReached):
        login.start_login(db, "new@example.com", now=BASE)

    seed_invite(db, workspace_id, "new@example.com", owner_id)
    start = login.start_login(
        db, "new@example.com", now=BASE + timedelta(minutes=1)
    )
    wrong = "000000" if start.code != "000000" else "000001"
    with pytest.raises(signup.CodeMismatch):
        login.sign_in_with_code(
            db, start.request_id, wrong, now=BASE + timedelta(minutes=1)
        )
    pending = login.pending_login_request(db, start.request_id)
    assert pending is not None and pending.tries == 1

    signed_in = login.sign_in_with_code(
        db,
        start.request_id,
        start.code,
        now=BASE + timedelta(minutes=2),
    )
    assert signed_in.session_token
    assert signed_in.result.workspace.id == workspace_id
    assert signed_in.result.created_user is True
    with pytest.raises(signup.CodeUsed):
        login.sign_in_with_code(
            db, start.request_id, start.code, now=BASE + timedelta(minutes=3)
        )

    seed_admission(
        db, "approved@gmail.com", "Approved Studio", owner_id, "owner@example.com"
    )
    personal = login.start_login(
        db, "approved@gmail.com", now=BASE + timedelta(minutes=4)
    )
    activated = login.sign_in_with_link(
        db, personal.link_token, now=BASE + timedelta(minutes=5)
    )
    assert activated.result.created_workspace is True
    assert activated.result.workspace.kind == "personal"
    assert activated.result.workspace.name == "Approved Studio"
    assert activated.result.workspace.owner_email == "approved@gmail.com"
    expired = login.start_login(db, "owner@example.com", now=BASE + timedelta(minutes=6))
    with pytest.raises(signup.LinkExpired):
        login.sign_in_with_link(db, expired.link_token, now=BASE + timedelta(hours=1))
    with db.read() as session:
        admission = session.scalar(
            select(models.PersonalWorkspaceAdmission).where(
                models.PersonalWorkspaceAdmission.email == "approved@gmail.com"
            )
        )
        records = session.scalars(select(models.WorkspaceAdminEvent).where(
            models.WorkspaceAdminEvent.action == "sign_in",
        ).order_by(models.WorkspaceAdminEvent.id)).all()
        events = [project_history(record, "account@example.com") for record in records]
        assert [(event["method"], event["outcome"]) for event in events] == [
            ("email_code", "completed"), ("email_code", "failed"),
            ("email_link", "completed"), ("email_link", "failed"),
        ]
        assert events[1]["subject_user_id"] == signed_in.user_id
        assert events[1]["reason"] == "used_proof"
        assert events[-1]["subject_user_id"] == owner_id
        assert events[-1]["reason"] == "expired_proof"
        assert all(expired.link_token not in row.detail and start.request_id not in row.detail for row in records)
    assert admission is not None
    assert admission.activated_workspace_id == activated.result.workspace.id
    assert count(db, models.WorkspaceAdmission) == 1
