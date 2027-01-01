import base64
import hashlib
import json
import shutil
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select

from easley_core.audit import project_history
from easley_core.config import load_config
from easley_core.identity import handoff
from easley_core.identity.credentials import hash_secret, stamp
from easley_core.identity.oauth import (
    MAX_OUTSTANDING_API_HANDOFFS,
    AuthorizationError,
    ConsentFlowError,
    OAuthError,
    OAuthService,
    UnknownClientError,
    normalize_api_scope,
    normalize_mcp_scope,
)
from easley_core.identity.oauth_metadata import (
    ClientMetadataResolver,
    ClientMetadataUnsafe,
    MetadataResponse,
    metadata_client_url,
)
from easley_core.identity.protocol_routes import router as protocol_router
from easley_core.store.database import Database
from easley_core.store import models
from easley_core.store.models import OAuthToken

SERVER = "https://fixture.easley.test"
BASE = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
CLIENT_ID = "fixture-cli-client"
REDIRECT_URI = "http://127.0.0.1:53682/oauth/callback"
VERIFIER = "test-verifier-0123456789abcdefghijklmnopqrstuvwxyz"


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@pytest.fixture
def database(core_sample, tmp_path):
    path = tmp_path / "core.db"
    shutil.copy(core_sample / "core.db", path)
    opened = Database(path)
    try:
        yield opened
    finally:
        opened.close()


def build_service(database, now, metadata=None):
    return OAuthService(
        database,
        base_url=SERVER,
        mcp_resource=SERVER + "/mcp",
        api_resource=SERVER + "/api",
        metadata=metadata,
        now=lambda: now,
    )


def seed_mcp_token(
    database,
    *,
    plain,
    now,
    user_id=2,
    ttl=timedelta(hours=1),
    resource=SERVER + "/mcp",
    scope="mcp",
    family="fixture-mcp-family",
):
    with database.write() as session:
        if session.get(models.OAuthClient, CLIENT_ID) is None:
            session.add(models.OAuthClient(
                id=CLIENT_ID,
                redirect_uris='["http://127.0.0.1:53682/oauth/callback"]',
                created_at=stamp(now),
            ))
        token = models.OAuthToken(
            token_hash=hash_secret(plain),
            family_id=family,
            kind="access",
            user_id=user_id,
            client_id=CLIENT_ID,
            resource=resource,
            scope=scope,
            expires_at=stamp(now + ttl),
            revoked_at=None,
            created_at=stamp(now),
        )
        session.add(token)
        session.flush()
        return token.id


def _events_since(database, now, *actions):
    with database.read() as session:
        events = session.scalars(select(models.WorkspaceAdminEvent).where(
            models.WorkspaceAdminEvent.created_at == stamp(now),
            models.WorkspaceAdminEvent.action.in_(actions),
        ).order_by(models.WorkspaceAdminEvent.id)).all()
        return [project_history(event, "creator@example.com") for event in events]


def test_oauth_grant_rotates_and_revokes_its_family(database):
    now = BASE + timedelta(hours=1)
    service = build_service(database, now)

    first = service.token(
        {
            "grant_type": "refresh_token",
            "refresh_token": "fixture-refresh-token",
            "client_id": CLIENT_ID,
        }
    )
    assert first.scope == "apps:read apps:manage"
    assert first.access_token and first.refresh_token
    assert (
        service.authenticate_access(
            first.access_token, resource=SERVER + "/api", now=now
        )
        is not None
    )

    with pytest.raises(OAuthError) as reused:
        service.token(
            {
                "grant_type": "refresh_token",
                "refresh_token": "fixture-refresh-token",
                "client_id": CLIENT_ID,
            }
        )
    assert reused.value.code == "invalid_grant"

    with pytest.raises(OAuthError) as family:
        service.token(
            {
                "grant_type": "refresh_token",
                "refresh_token": first.refresh_token,
                "client_id": CLIENT_ID,
            }
        )
    assert family.value.code == "invalid_grant"
    with database.read() as session:
        rows = session.scalars(
            select(OAuthToken).where(OAuthToken.family_id == "fixture-family")
        ).all()
    assert rows and all(row.revoked_at for row in rows)
    refresh, revoke = _events_since(
        database, now, "oauth_token_refreshed", "oauth_grant_revoked_on_reuse",
    )
    assert refresh["source"] == "api"
    assert revoke["actor_type"] == revoke["source"] == "system"
    assert revoke["actor_id"] is None and revoke["reason"] == "refresh_reuse"
    _check_api_handoff_revocation(database)


def test_code_exchange_requires_pkce_session_and_single_use(database):
    now = BASE + timedelta(minutes=1)
    service = build_service(database, now)
    challenge = pkce_challenge(VERIFIER)

    def start(session_token):
        return service.begin_authorization(
            client_id=CLIENT_ID,
            redirect_uri=REDIRECT_URI,
            state="fixture-state",
            code_challenge=challenge,
            code_challenge_method="S256",
            resource=SERVER + "/api",
            scope="apps:read",
            session_token=session_token,
        )

    started = start("fixture-session-creator")
    assert started.signed_in
    allowed = service.decide(
        cookie_token=started.cookie_token,
        request_id=started.request.id,
        decision="allow",
        session_token="fixture-session-creator",
    )
    assert allowed.code and allowed.error is None

    with pytest.raises(OAuthError) as wrong_verifier:
        service.token(
            {
                "grant_type": "authorization_code",
                "code": allowed.code,
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": "wrong-verifier",
                "resource": SERVER + "/api",
            }
        )
    assert wrong_verifier.value.code == "invalid_grant"

    exchanged = service.token(
        {
            "grant_type": "authorization_code",
            "code": allowed.code,
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
            "resource": SERVER + "/api",
        }
    )
    assert exchanged.scope == "apps:read"
    with pytest.raises(OAuthError) as reused:
        service.token(
            {
                "grant_type": "authorization_code",
                "code": allowed.code,
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": VERIFIER,
                "resource": SERVER + "/api",
            }
        )
    assert reused.value.code == "invalid_grant"

    signed_out = start(None)
    assert not signed_out.signed_in
    with pytest.raises(ConsentFlowError) as no_session:
        service.decide(
            cookie_token=signed_out.cookie_token,
            request_id=signed_out.request.id,
            decision="allow",
            session_token="not-a-live-session",
        )
    assert no_session.value.kind == "signed_out"

    other_account = start("fixture-session-creator")
    with pytest.raises(ConsentFlowError) as mismatch:
        service.decide(
            cookie_token=other_account.cookie_token,
            request_id=other_account.request.id,
            decision="allow",
            session_token="fixture-owner-session",
        )
    assert mismatch.value.kind == "mismatch"
    with pytest.raises(ConsentFlowError) as removed:
        service.decide(
            cookie_token=other_account.cookie_token,
            request_id=other_account.request.id,
            decision="allow",
            session_token="fixture-session-creator",
        )
    assert removed.value.kind == "expired"
    denied_request = start("fixture-session-creator")
    denied = service.decide(
        cookie_token=denied_request.cookie_token,
        request_id=denied_request.request.id, decision="deny",
        session_token="fixture-session-creator",
    )
    assert denied.error == "access_denied"
    events = _events_since(database, now, "oauth_consent_decided", "oauth_granted")
    assert [(event["action"], event["outcome"], event["source"]) for event in events] == [
        ("oauth_consent_decided", "accepted", "dashboard"),
        ("oauth_granted", "completed", "api"),
        ("oauth_consent_decided", "denied", "dashboard"),
    ]
    assert all(allowed.code not in str(event) and VERIFIER not in str(event) for event in events)
    _check_api_handoff_single_use_and_route(database)


def test_resources_and_scopes_stay_separate(database):
    now = BASE + timedelta(minutes=1)
    service = build_service(database, now)
    challenge = pkce_challenge(VERIFIER)

    assert normalize_api_scope("") is None
    assert normalize_api_scope("offline_access") is None
    assert (
        normalize_api_scope("apps:use apps:read offline_access")
        == "apps:read apps:use offline_access"
    )
    assert normalize_mcp_scope("") == "mcp"
    assert normalize_mcp_scope("offline_access") == "offline_access"
    assert normalize_mcp_scope("apps:read") is None

    args = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "state": "fixture-state",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "session_token": "fixture-session-creator",
    }
    with pytest.raises(AuthorizationError) as empty_api:
        service.begin_authorization(resource=SERVER + "/api", scope="", **args)
    assert empty_api.value.code == "invalid_scope"
    with pytest.raises(AuthorizationError) as api_scope_on_mcp:
        service.begin_authorization(resource=SERVER + "/mcp", scope="apps:read", **args)
    assert api_scope_on_mcp.value.code == "invalid_scope"

    refresh = {
        "grant_type": "refresh_token",
        "refresh_token": "fixture-refresh-token",
        "client_id": CLIENT_ID,
    }
    with pytest.raises(OAuthError) as mismatch:
        service.token({**refresh, "resource": SERVER + "/mcp"})
    assert mismatch.value.code == "invalid_grant"
    with pytest.raises(OAuthError) as expansion:
        service.token({**refresh, "scope": "apps:read apps:manage apps:use"})
    assert expansion.value.code == "invalid_scope"

    narrowed = service.token({**refresh, "scope": "apps:read"})
    assert narrowed.scope == "apps:read"
    [event] = _events_since(database, now, "oauth_scope_changed")
    assert event["before"] == {"scopes": "apps:read apps:manage"}
    assert event["after"] == {"scopes": "apps:read"}

    _check_api_handoff_scopes(database)


def test_metadata_clients_fail_closed_before_fetching(database):
    calls = []

    def fetch(url, addresses, timeout):
        calls.append((url, addresses))
        return MetadataResponse(
            200,
            "application/json",
            json.dumps(
                {
                    "client_id": url,
                    "client_name": "example client",
                    "redirect_uris": ["https://client.example.test/callback"],
                }
            ).encode(),
        )

    def resolver(addresses):
        return ClientMetadataResolver(
            fetch, lookup=lambda host: addresses, now=lambda: BASE, timeout=1
        )

    doc_url = "https://client.example.test/oauth/client.json"
    for addresses in (["127.0.0.1"], ["93.184.216.34", "10.0.0.1"]):
        with pytest.raises(ClientMetadataUnsafe):
            resolver(addresses).resolve(doc_url)
    assert calls == []
    for identifier in (
        "http://client.example.test/oauth/client.json",
        "https://client.example.test/oauth/client.json?x=1",
        "https://user@client.example.test/oauth/client.json",
        "not-a-url",
    ):
        assert metadata_client_url(identifier) is None
        with pytest.raises(ClientMetadataUnsafe):
            ClientMetadataResolver(
                fetch, lookup=lambda host: ["93.184.216.34"]
            ).resolve(identifier)

    pinned = resolver(["93.184.216.34"])
    resolved = pinned.resolve(doc_url)
    assert resolved.redirect_uris == ("https://client.example.test/callback",)
    assert calls == [(doc_url, ("93.184.216.34",))]
    pinned.resolve(doc_url)
    assert len(calls) == 1

    with pytest.raises(UnknownClientError):
        build_service(database, BASE, metadata=pinned).authorize_client(
            doc_url, "https://evil.test/cb"
        )


def _check_api_handoff_scopes(database):
    now = BASE + timedelta(hours=1)
    service = build_service(database, now)
    parent_id = seed_mcp_token(database, plain="fixture-mcp-parent", now=now)

    issued = service.issue_api_access(
        token_id=parent_id, user_id=2, workspace_id=1, scopes=[]
    )
    assert issued["scope"] == "apps:read"
    assert issued["expires_in"] == 60
    code = issued["handoff_code"]
    assert isinstance(code, str) and len(code) == 64
    with database.read() as session:
        row = session.get(models.OAuthApiHandoff, hash_secret(code))
        assert row is not None
        assert row.code_hash == hash_secret(code)
        assert row.code_hash != code
        assert row.parent_token_id == parent_id
        assert row.consumed_at is None

    scoped = service.issue_api_access(
        token_id=parent_id,
        user_id=2,
        workspace_id=1,
        scopes=["apps:use", "apps:read", "apps:use"],
    )
    assert scoped["scope"] == "apps:read apps:use"
    for bad_scopes in (
        ["offline_access"],
        ["apps:read", "offline_access"],
        ["unknown"],
        ["apps:read", 1],
    ):
        with pytest.raises(OAuthError) as invalid_scope:
            service.issue_api_access(
                token_id=parent_id, user_id=2, workspace_id=1, scopes=bad_scopes
            )
        assert invalid_scope.value.code == "invalid_scope"

    api_parent = seed_mcp_token(
        database,
        plain="fixture-api-parent",
        now=now,
        resource=SERVER + "/api",
        family="api-parent-family",
    )
    offline_parent = seed_mcp_token(
        database,
        plain="fixture-offline-parent",
        now=now,
        scope="offline_access",
        family="offline-parent-family",
    )
    for arguments in (
        {"token_id": 0, "user_id": 2, "workspace_id": 1},
        {"token_id": parent_id, "user_id": 3, "workspace_id": 1},
        {"token_id": parent_id, "user_id": 2, "workspace_id": 2},
        {"token_id": api_parent, "user_id": 2, "workspace_id": 1},
        {"token_id": offline_parent, "user_id": 2, "workspace_id": 1},
    ):
        with pytest.raises(OAuthError) as bad_parent:
            service.issue_api_access(scopes=[], **arguments)
        assert bad_parent.value.code == "invalid_grant"

    tokens = service.exchange_api_access(code)
    response = tokens.as_response()
    assert set(response) == {"access_token", "token_type", "expires_in", "scope"}
    assert response["token_type"] == "Bearer"
    assert response["scope"] == "apps:read"
    assert 0 < response["expires_in"] <= 900
    assert service.authenticate_access(
        tokens.access_token, resource=SERVER + "/api", now=now
    ) is not None
    assert service.authenticate_access(
        tokens.access_token, resource=SERVER + "/mcp", now=now
    ) is None
    with database.read() as session:
        row = session.scalar(
            select(OAuthToken).where(
                OAuthToken.token_hash == hash_secret(tokens.access_token)
            )
        )
        assert row is not None
        assert (row.kind, row.resource, row.scope) == (
            "access", SERVER + "/api", "apps:read"
        )
        assert row.family_id == "fixture-mcp-family"
        link = session.get(models.OAuthApiAccessLink, row.id)
        assert link is not None
        assert (link.parent_token_id, link.workspace_id) == (parent_id, 1)
        refreshes = session.scalar(
            select(func.count()).select_from(OAuthToken).where(
                OAuthToken.family_id == "fixture-mcp-family",
                OAuthToken.kind == "refresh",
            )
        )
        assert refreshes == 0

    scoped_tokens = service.exchange_api_access(scoped["handoff_code"])
    assert scoped_tokens.scope == "apps:read apps:use"
    assert 0 < scoped_tokens.expires_in <= 900


def _check_api_handoff_revocation(database):
    now = BASE + timedelta(hours=1)
    service = build_service(database, now)
    short_parent = seed_mcp_token(
        database,
        plain="fixture-short-parent",
        now=now,
        ttl=timedelta(minutes=10),
        family="short-family",
    )
    issued = service.issue_api_access(
        token_id=short_parent, user_id=2, workspace_id=1, scopes=["apps:use"]
    )
    assert issued["expires_in"] <= 600
    tokens = service.exchange_api_access(issued["handoff_code"])
    assert tokens.scope == "apps:use"
    assert 0 < tokens.expires_in <= 600
    with database.read() as session:
        token_row = session.scalar(
            select(OAuthToken).where(
                OAuthToken.token_hash == hash_secret(tokens.access_token)
            )
        )
        parent_row = session.get(OAuthToken, short_parent)
        assert token_row is not None and parent_row is not None
        assert token_row.expires_at == parent_row.expires_at
        token_id = token_row.id
        token_expires_at = token_row.expires_at
        app = session.scalars(
            select(models.App).where(
                models.App.workspace_id == 1, models.App.deleted_at.is_(None)
            )
        ).first()
        assert app is not None

    delegated_key, delegated_row = handoff.create_app_key(
        database,
        app_id=app.id,
        workspace_id=1,
        user_id=2,
        token_id=token_id,
        now=now,
    )
    assert delegated_row.expires_at == token_expires_at
    assert handoff.authorize_app_key(
        database, app_id=app.id, key=delegated_key, now=now
    ) is not None
    normal_key, normal_row = handoff.create_app_key(
        database,
        app_id=app.id,
        workspace_id=1,
        user_id=2,
        token_id=0,
        now=now,
    )
    assert normal_row.expires_at == stamp(now + handoff.APP_KEY_TTL)
    assert handoff.authorize_app_key(
        database, app_id=app.id, key=normal_key, now=now
    ) is not None

    with database.write() as session:
        session.get(OAuthToken, short_parent).revoked_at = stamp(now)
    assert service.authenticate_access(
        tokens.access_token, resource=SERVER + "/api", now=now
    ) is None
    assert handoff.authorize_app_key(
        database, app_id=app.id, key=delegated_key, now=now
    ) is None
    assert handoff.authorize_app_key(
        database, app_id=app.id, key=normal_key, now=now
    ) is not None
    with pytest.raises(handoff.HandoffUnauthorized):
        handoff.create_app_key(
            database,
            app_id=app.id,
            workspace_id=1,
            user_id=2,
            token_id=token_id,
            now=now,
        )

    family_parent = seed_mcp_token(
        database,
        plain="fixture-family-parent",
        now=now,
        family="family-revoke",
    )
    with database.write() as session:
        session.add(OAuthToken(
            token_hash=hash_secret("fixture-family-refresh"),
            family_id="family-revoke",
            kind="refresh",
            user_id=2,
            client_id=CLIENT_ID,
            resource=SERVER + "/mcp",
            scope="mcp",
            expires_at=stamp(now + timedelta(hours=1)),
            revoked_at=None,
            created_at=stamp(now),
        ))
    family_code = service.issue_api_access(
        token_id=family_parent, user_id=2, workspace_id=1, scopes=[]
    )["handoff_code"]
    family_tokens = service.exchange_api_access(family_code)
    rotated = service.token(
        {
            "grant_type": "refresh_token",
            "refresh_token": "fixture-family-refresh",
            "client_id": CLIENT_ID,
        }
    )
    assert rotated.refresh_token != "fixture-family-refresh"
    with pytest.raises(OAuthError) as reused_family:
        service.token(
            {
                "grant_type": "refresh_token",
                "refresh_token": "fixture-family-refresh",
                "client_id": CLIENT_ID,
            }
        )
    assert reused_family.value.code == "invalid_grant"
    assert service.authenticate_access(
        family_tokens.access_token, resource=SERVER + "/api", now=now
    ) is None

    scope_parent = seed_mcp_token(
        database,
        plain="fixture-scope-parent",
        now=now,
        family="scope-family",
    )
    scope_pending = service.issue_api_access(
        token_id=scope_parent, user_id=2, workspace_id=1, scopes=[]
    )["handoff_code"]
    scope_tokens = service.exchange_api_access(
        service.issue_api_access(
            token_id=scope_parent, user_id=2, workspace_id=1, scopes=[]
        )["handoff_code"]
    )
    with database.write() as session:
        session.get(OAuthToken, scope_parent).scope = "offline_access"
    assert service.authenticate_access(
        scope_tokens.access_token, resource=SERVER + "/api", now=now
    ) is None
    with pytest.raises(OAuthError) as scoped_out:
        service.exchange_api_access(scope_pending)
    assert scoped_out.value.code == "invalid_grant"
    with pytest.raises(OAuthError) as no_mcp:
        service.issue_api_access(
            token_id=scope_parent, user_id=2, workspace_id=1, scopes=[]
        )
    assert no_mcp.value.code == "invalid_grant"
    with database.write() as session:
        session.execute(
            delete(models.OAuthApiHandoff).where(
                models.OAuthApiHandoff.code_hash == hash_secret(scope_pending)
            )
        )

    removal_parent = seed_mcp_token(
        database,
        plain="fixture-removal-parent",
        now=now,
        family="removal-family",
    )
    removal_tokens = service.exchange_api_access(
        service.issue_api_access(
            token_id=removal_parent, user_id=2, workspace_id=1, scopes=[]
        )["handoff_code"]
    )
    pending_code = service.issue_api_access(
        token_id=removal_parent, user_id=2, workspace_id=1, scopes=[]
    )["handoff_code"]
    with database.write() as session:
        session.add(models.RemovedMember(
            user_id=2,
            workspace_id=1,
            removed_by_id=1,
            removed_at=stamp(now),
        ))
    assert service.authenticate_access(
        removal_tokens.access_token, resource=SERVER + "/api", now=now
    ) is None
    with pytest.raises(OAuthError):
        service.exchange_api_access(pending_code)
    with pytest.raises(OAuthError):
        service.issue_api_access(
            token_id=removal_parent, user_id=2, workspace_id=1, scopes=[]
        )


def _check_api_handoff_single_use_and_route(database):
    now = BASE + timedelta(hours=1)
    service = build_service(database, now)
    config = load_config(
        None,
        {
            "EASLEY_ENV": "dev",
            "BASE_URL": SERVER,
            "SITE_DOMAIN": "lvh.me",
            "SITE_PORT": "8080",
        },
    )
    app = FastAPI()
    app.state.database = database
    app.state.config = config
    app.state.oauth = service
    app.include_router(protocol_router)
    parent_id = seed_mcp_token(
        database, plain="fixture-route-parent", now=now, family="route-family"
    )
    code = service.issue_api_access(
        token_id=parent_id, user_id=2, workspace_id=1, scopes=[]
    )["handoff_code"]

    with TestClient(app) as client:
        query_only = client.post(
            "/api/v1/auth/exchange",
            params={"handoff_code": code},
            json={},
        )
        assert query_only.status_code == 400
        assert query_only.headers["cache-control"] == "no-store"
        malformed = client.post(
            "/api/v1/auth/exchange",
            headers={"Content-Type": "application/json"},
            content="{",
        )
        assert malformed.status_code == 400
        assert malformed.headers["cache-control"] == "no-store"
        assert malformed.json()["error"]["code"] == "invalid_request"
        duplicate = client.post(
            "/api/v1/auth/exchange",
            headers={"Content-Type": "application/json"},
            content='{"handoff_code":"first-secret","handoff_code":"second-secret"}',
        )
        assert duplicate.status_code == 400
        assert duplicate.json()["error"]["code"] == "invalid_request"
        assert "first-secret" not in duplicate.text
        assert "second-secret" not in duplicate.text
        oversized = client.post(
            "/api/v1/auth/exchange",
            headers={"Content-Type": "application/json"},
            content='{"handoff_code":"' + "x" * 9000 + '"}',
        )
        assert oversized.status_code == 413
        assert oversized.json()["error"]["code"] == "limit_exceeded"
        surrogate = client.post(
            "/api/v1/auth/exchange",
            headers={"Content-Type": "application/json"},
            content='{"handoff_code":"\\ud800"}',
        )
        assert surrogate.status_code == 400
        assert surrogate.json()["error"]["code"] == "invalid_request"
        assert "\\ud800" not in surrogate.text

        response = client.post(
            "/api/v1/auth/exchange",
            headers={"Content-Type": "application/json"},
            content=' \n\t{"handoff_code":"' + code + '"}',
        )
        assert response.status_code == 200
        body = response.json()
        assert set(body) == {"access_token", "token_type", "expires_in", "scope"}
        assert body["token_type"] == "Bearer"
        assert body["scope"] == "apps:read"
        assert 0 < body["expires_in"] <= 900
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["pragma"] == "no-cache"
        assert response.headers["x-request-id"].startswith("req_")
        access = body["access_token"]
        me = client.get(
            "/api/v1/me", headers={"Authorization": "Bearer " + access}
        )
        assert me.status_code == 200
        assert me.json()["auth"]["scope"] == "apps:read"

        replay = client.post("/api/v1/auth/exchange", json={"handoff_code": code})
        assert replay.status_code == 400
        assert replay.headers["cache-control"] == "no-store"
        assert code not in replay.text
        error = replay.json()["error"]
        assert set(error) == {"code", "message", "retryable", "request_id"}
        assert error["code"] == "invalid_request"
        assert error["retryable"] is False
        assert error["request_id"] == replay.headers["x-request-id"]

        with database.write() as session:
            session.get(OAuthToken, parent_id).revoked_at = stamp(now)
        denied = client.get(
            "/api/v1/me", headers={"Authorization": "Bearer " + access}
        )
        assert denied.status_code == 401
        assert denied.json()["error"]["code"] == "unauthorized"
        assert denied.headers["cache-control"] == "no-store"

        unknown = client.post(
            "/api/v1/auth/exchange",
            json={"handoff_code": "unknown-secret-value"},
        )
        assert unknown.status_code == 400
        assert "unknown-secret-value" not in unknown.text
        assert unknown.json()["error"]["code"] == "invalid_request"

    issued, exchanged = _events_since(database, now, "api_handoff_issued", "api_handoff_exchanged")
    assert issued["source"] == "mcp" and exchanged["source"] == "api"
    assert issued["scopes"] == exchanged["scopes"] == "apps:read"
    assert code not in str(issued) and code not in str(exchanged) and access not in str(exchanged)

    with pytest.raises(OAuthError) as unknown_service:
        service.exchange_api_access("not-a-handoff-code")
    assert unknown_service.value.code == "invalid_grant"
    service_parent = seed_mcp_token(
        database,
        plain="fixture-service-parent",
        now=now,
        family="service-family",
    )
    expiring = service.issue_api_access(
        token_id=service_parent, user_id=2, workspace_id=1, scopes=[]
    )
    later = build_service(database, now + timedelta(seconds=61))
    with pytest.raises(OAuthError) as expired:
        later.exchange_api_access(expiring["handoff_code"])
    assert expired.value.code == "invalid_grant"

    cap_parent = seed_mcp_token(
        database,
        plain="fixture-cap-parent",
        now=now,
        family="cap-family",
    )
    for _ in range(MAX_OUTSTANDING_API_HANDOFFS):
        later.issue_api_access(
            token_id=cap_parent, user_id=2, workspace_id=1, scopes=[]
        )
    with pytest.raises(OAuthError) as capped:
        later.issue_api_access(
            token_id=cap_parent, user_id=2, workspace_id=1, scopes=[]
        )
    assert capped.value.code == "invalid_request"
    even_later = build_service(database, now + timedelta(seconds=122))
    fresh = even_later.issue_api_access(
        token_id=cap_parent, user_id=2, workspace_id=1, scopes=[]
    )
    assert fresh["handoff_code"]
    with database.read() as session:
        remaining = session.scalars(select(models.OAuthApiHandoff)).all()
        assert len(remaining) == 1
        assert remaining[0].code_hash == hash_secret(fresh["handoff_code"])
    even_later.exchange_api_access(fresh["handoff_code"])
    with database.read() as session:
        linked = session.scalars(select(models.OAuthApiAccessLink)).all()
        assert any(link.parent_token_id == cap_parent for link in linked)
