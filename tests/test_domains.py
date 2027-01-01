import io
import json
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from threading import Event
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from easley_core.apps import catalog
from easley_core.apps.catalog import transfer_member_apps
from easley_core.apps.executor import Executor
from easley_core.audit import project_history
from easley_core.domains import (
    Actor,
    AddRequest,
    AppServing,
    Code,
    DNSProvider,
    DomainService,
    DomainStore,
    OwnershipClaim,
    OwnershipVerifier,
    Problem,
    Registration,
    RegistrationRequest,
    claim_record_name,
)
from easley_core.domains import adapters
from easley_core.domains.route import HttpRouteVerifier
from easley_core.domains.setup import DNSInspection
from easley_core.domains.store import (
    AcquireLease,
    ServingEvidence,
    Stale,
)
from easley_core.identity.credentials import new_control_session, stamp
from easley_core.identity.handoff import create_app_key
from easley_core.store import models
from easley_core.store.database import Database

BASE = datetime(2026, 5, 1, 12, 0, tzinfo=UTC)


def seed_owner(database):
    with database.write() as session:
        workspace = models.Workspace(
            kind="personal",
            domain=None,
            name="Owner Studio",
            owner_email="owner@example.com",
            host="owner.example",
            plan="free",
            created_at=stamp(BASE),
            name_key="owner studio",
            app_limit=None,
            member_limit=None,
            limits_revision=0,
        )
        session.add(workspace)
        session.flush()
        user = models.User(
            email="owner@example.com",
            workspace_id=workspace.id,
            created_at=stamp(BASE),
        )
        session.add(user)
        session.flush()
        control, _, _ = new_control_session(user.id, BASE)
        session.add(control)
        return workspace.id, user.id, control.id


def seed_app(database, workspace_id, user_id, app_id, port=21000):
    with database.write() as session:
        session.add(
            models.App(
                id=app_id,
                workspace_id=workspace_id,
                creator_id=user_id,
                name=app_id,
                origin=app_id,
                current_version=1,
                digest="digest-1",
                public=0,
                desired="running",
                state="running",
                control_revision=0,
                lifecycle_action_id=0,
                lifecycle_action="",
                lifecycle_stage="",
                lifecycle_detail="",
                port=port,
                provider_handle="",
                active_version=1,
                active_digest="digest-1",
                active_image_id="",
                active_container_id="",
                observed_attempt_version=0,
                observed_version=0,
                observed_digest="",
                observed_image_id="",
                observed_container_id="",
                runtime_outcome="verified",
                runtime_detail="",
                runtime_updated_at=None,
                created_at=stamp(BASE),
                updated_at=stamp(BASE),
                deleted_at=None,
                delete_outcome="",
                delete_detail="",
                team_editing=0,
            )
        )


def test_app_deletion_audits_access_revocation_once(tmp_path):
    database = Database(tmp_path / "domains.db", initialize=True)
    try:
        workspace_id, user_id, session_id = seed_owner(database)
        seed_app(database, workspace_id, user_id, "app_site")
        store = DomainStore(database)
        service = DomainService(
            store, FakeApps(), workspace_limit=3, installation_limit=10, now=lambda: BASE,
        )
        hostname = "app.example.net"
        draft = service.add(
            Actor(workspace_id, user_id, session_id),
            AddRequest(
                hostname=hostname, app_id="app_site",
                setup=DNSInspection(hostname, "example.net", "godaddy", "in_use", "old.example.net"),
            ),
        )
        key, _ = create_app_key(
            database, app_id="app_site", workspace_id=workspace_id, user_id=user_id, now=BASE,
        )
        owner = catalog.Actor(workspace_id, user_id, can_manage=True, audit_source="api")
        arguments = (database, owner, "app_site", "delete", 0, "delete-with-access", BASE)
        requested = catalog.begin_lifecycle(*arguments, now=BASE)
        assert catalog.begin_lifecycle(*arguments, now=BASE).operation.id == requested.operation.id
        assert store.group(workspace_id, draft.id).app_id is None

        class Provider:
            def delete(self, app, cancel):
                assert app.id == "app_site" and not cancel.is_set()

        executor = Executor(
            database, Provider(), lambda *_: nullcontext(),
            lambda *_: pytest.fail("Deletion must not read a build snapshot"),
            delete_storage=lambda *_: None, now=lambda: BASE,
        )
        executor.run(requested.operation.id, Event())
        with database.read() as session:
            assert session.get(models.App, "app_site").deleted_at is not None
            assert session.scalar(select(models.AppAccessKey).where(
                models.AppAccessKey.app_id == "app_site",
            )) is None
            events = session.scalars(select(models.WorkspaceAdminEvent).where(
                models.WorkspaceAdminEvent.action.in_((
                    "app_keys_revoked", "app_domains_detached", "app_delete_requested",
                    "app_delete_finished",
                )),
            ).order_by(models.WorkspaceAdminEvent.id)).all()
            assert all(key not in event.detail for event in events)
            projected = [project_history(event, "owner@example.com") for event in events]
            assert [(event["action"], event["outcome"]) for event in projected] == [
                ("app_delete_requested", "accepted"),
                ("app_keys_revoked", "completed"), ("app_domains_detached", "completed"),
                ("app_delete_finished", "completed"),
            ]
            assert all(event["operation_id"] == requested.operation.id for event in projected)
    finally:
        database.close()


def set_domains_allowed(database, workspace_id, enabled):
    with database.write() as session:
        policy = session.get(models.WorkspacePolicy, workspace_id)
        if policy is None:
            session.add(
                models.WorkspacePolicy(
                    workspace_id=workspace_id,
                    scope="standard",
                    join_mode="email",
                    admitted_domain=None,
                    custom_domains_enabled=int(enabled),
                    revision=1,
                )
            )
        else:
            policy.custom_domains_enabled = int(enabled)
            policy.revision += 1


class FakeDNS:
    def __init__(self):
        self.txt = {}
        self.addrs = {}

    def lookup_txt(self, name, timeout=None):
        return self.txt.get(name, [])

    def lookup_net_ip(self, network, host, timeout=None):
        return self.addrs.get(host, [])


class FakeProvider:
    def __init__(self):
        self.registrations = {}
        self.creates = 0
        self.deletes = 0

    def create(self, request: RegistrationRequest) -> Registration:
        self.creates += 1
        registration = Registration(
            id=f"reg-{self.creates}",
            hostname=request.hostname,
            status="active",
            ssl_status="active",
            certificate_method="txt",
        )
        self.registrations[registration.id] = registration
        return registration

    def get(self, registration_id: str) -> Registration:
        return self.registrations[registration_id]

    def list_by_hostname(self, hostname: str, limit: int):
        return [
            registration
            for registration in self.registrations.values()
            if registration.hostname == hostname
        ][:limit]

    def revalidate(self, registration_id, request):
        return self.get(registration_id)

    def delete(self, registration_id: str) -> None:
        self.deletes += 1
        self.registrations.pop(registration_id, None)


class FakeApps:
    def __init__(self):
        self.available = True

    def resolve_serving(self, app_id: str) -> AppServing:
        return AppServing(
            app_id=app_id, available=self.available, exists=True
        )


class ProbeSocket:
    def __init__(self, generation, host, app_id="app_site"):
        self.generation = generation
        self.host = host
        self.app_id = app_id
        self.request = b""

    def sendall(self, data):
        self.request += data

    def makefile(self, _mode):
        request, _, body = self.request.partition(b"\r\n\r\n")
        assert not body
        method, target, _ = request.split(b"\r\n", 1)[0].decode().split()
        url = urlsplit(target)
        assert method == "GET" and url.path == "/__easley/domain-check"
        assert b"accept-encoding: identity" in request.lower()
        reply = json.dumps(
            {
                "version": 1,
                "hostname": self.host,
                "app_id": self.app_id,
                "binding_generation": self.generation(),
                "nonce": parse_qs(url.query)["nonce"][0],
            }
        ).encode()
        return io.BytesIO(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Connection: close\r\nContent-Length: " + str(len(reply)).encode() + b"\r\n\r\n" + reply
        )

    def settimeout(self, timeout):
        assert timeout > 0

    def close(self):
        pass


def test_add_draft_binds_one_public_claim_to_exact_hostnames(tmp_path):
    database = Database(tmp_path / "domains.db", initialize=True)
    workspace_id, user_id, session_hash = seed_owner(database)
    store = DomainStore(database)
    service = DomainService(
        store,
        FakeApps(),
        workspace_limit=3,
        installation_limit=10,
        now=lambda: BASE,
        random_bytes=lambda size: b"\x07" * size,
    )
    actor = Actor(workspace_id, user_id, session_hash)
    try:
        view = service.add(
            actor,
            AddRequest(
                hostname="ExAmPlE.com.",
                www=True,
                dns_provider=DNSProvider.CLOUDFLARE,
                request_id="add-1",
            ),
        )
        assert view.dns_provider == DNSProvider.CLOUDFLARE
        assert view.claim.name == claim_record_name("example.com")
        assert view.claim.value.startswith("easley-domain-verification=")
        assert {host.hostname for host in view.hostnames} == {
            "example.com",
            "www.example.com",
        }
        assert not view.claim.verified

        replayed = service.add(
            actor,
            AddRequest(
                hostname="example.com",
                www=True,
                dns_provider=DNSProvider.CLOUDFLARE,
                request_id="add-1",
            ),
        )
        assert replayed.id == view.id
        assert replayed.claim.value == view.claim.value

        with pytest.raises(Problem) as reused:
            service.add(
                actor,
                AddRequest(
                    hostname="example.com",
                    www=True,
                    dns_provider=DNSProvider.OTHER,
                    request_id="add-1",
                ),
            )
        assert reused.value.code == Code.DOMAIN_CONFLICT

        with pytest.raises(Problem) as duplicate:
            service.add(
                actor,
                AddRequest(
                    hostname="example.com",
                    dns_provider=DNSProvider.OTHER,
                    request_id="add-2",
                ),
            )
        assert duplicate.value.code == Code.DOMAIN_CONFLICT

        with pytest.raises(Problem) as limited:
            DomainService(
                store,
                FakeApps(),
                workspace_limit=2,
                installation_limit=10,
                now=lambda: BASE,
                random_bytes=lambda size: b"\x07" * size,
            ).add(
                actor,
                AddRequest(
                    hostname="second-example.com",
                    dns_provider=DNSProvider.OTHER,
                    request_id="add-3",
                ),
            )
        assert limited.value.code == Code.DOMAIN_LIMIT_REACHED

        stored = store.group(workspace_id, view.id)
        assert stored.revision == 0
        assert stored.generation == 0
        assert len(stored.hostnames) == 2
        assert all(host.role in {"primary", "www"} for host in stored.hostnames)
    finally:
        database.close()


def test_ownership_lease_generation_and_provider_observation(tmp_path, monkeypatch):
    database = Database(tmp_path / "domains.db", initialize=True)
    workspace_id, user_id, session_hash = seed_owner(database)
    seed_app(database, workspace_id, user_id, "app_site")
    store = DomainStore(database)
    dns = FakeDNS()
    provider = FakeProvider()
    clock = [BASE]
    ready_mail = []
    service = DomainService(
        store,
        FakeApps(),
        provider=provider,
        dns=dns,
        route_verifier=HttpRouteVerifier(
            dns, lambda: clock[0], transport_factory=adapters.pinned_route_transport,
        ),
        routing_target="routes.example.net",
        workspace_limit=6,
        installation_limit=100,
        now=lambda: clock[0],
        random_bytes=lambda size: b"\x03" * size,
        lease_owner="worker",
        notify_ready=lambda email, host: ready_mail.append((email, host)),
    )
    service.initialize()
    actor = Actor(workspace_id, user_id, session_hash)
    try:
        draft = service.add(
            actor,
            AddRequest(
                hostname="custom-example.com",
                www=True,
                dns_provider=DNSProvider.CLOUDFLARE,
                request_id="add-1",
            ),
        )
        dns.txt[claim_record_name("custom-example.com")] = [
            draft.claim.value
        ]
        for host in ("custom-example.com", "www.custom-example.com"):
            dns.addrs[host] = ["1.1.1.1"]

        verified = service.verify_ownership(
            actor, draft.id, draft.revision
        )
        assert verified.claim.verified

        group = store.group(workspace_id, draft.id)
        lease = store.acquire_lease(
            AcquireLease(
                domain_id=group.hostname("primary").id,
                owner="stale-owner",
                expected_generation=group.generation,
                ttl=timedelta(minutes=2),
                now=clock[0],
            )
        )
        prepared = service.prepare(
            actor, verified.id, verified.revision, "app_site"
        )
        connected = service.connect(
            actor, prepared.id, prepared.revision
        )
        assert connected.connection_requested

        with pytest.raises(Stale):
            store.record_serving_evidence(
                ServingEvidence(lease=lease, observed_at=clock[0])
            )
        with pytest.raises(Stale):
            store.acquire_lease(
                AcquireLease(
                    domain_id=group.hostname("primary").id,
                    owner="worker",
                    expected_generation=group.generation,
                    ttl=timedelta(minutes=2),
                    now=clock[0],
                )
            )
        store.release_lease(lease, clock[0])

        def connect(connection):
            binding = store.binding_by_hostname(connection.host, clock[0])
            connection.sock = ProbeSocket(
                lambda: binding.generation, connection.host, binding.app_id,
            )

        monkeypatch.setattr(adapters._PinnedHTTPSConnection, "connect", connect)
        service.reconcile()

        current = store.group(workspace_id, draft.id)
        assert current.intent == "connect"
        assert current.generation == group.generation + 2
        assert provider.creates == 2
        for host in current.hostnames:
            assert host.provider_hostname_id
            assert host.provider_status == "active"
            assert host.provider_ssl_status == "active"
            assert host.serving_evidence_generation == current.generation

        live = service.get(actor, draft.id)
        assert live.connection_requested
        assert all(host.serving for host in live.hostnames)
        assert all(host.summary.value == "connected" for host in live.hostnames)

        replacement = OwnershipVerifier(
            dns, now=lambda: BASE + timedelta(days=8)
        )
        with pytest.raises(Problem) as expired:
            replacement.verify(
                "custom-example.com",
                OwnershipClaim(draft.claim.value, BASE + timedelta(days=7)),
            )
        assert expired.value.code == Code.CLAIM_EXPIRED
        assert ready_mail == []

        service.disconnect(actor, live.id, live.revision)
        hostname = "app.example.net"
        app_request = AddRequest(
            hostname=hostname,
            dns_provider=DNSProvider.OTHER,
            request_id="app-setup",
            app_id="app_site",
            setup=DNSInspection(hostname, "example.net", "godaddy", "in_use", "old.example.net"),
        )
        draft = service.add(actor, app_request)
        assert service.add(actor, app_request).id == draft.id
        assert service.app_setup(actor, "app_site").id == draft.id
        assert not draft.connection_requested
        assert not draft.hostnames[0].routing
        dns.txt[draft.claim.name] = [draft.claim.value]
        dns.addrs[hostname] = ["1.1.1.1"]
        service.reconcile()
        prepared = service.get(actor, draft.id)
        assert prepared.claim.verified and prepared.can_connect
        assert not prepared.hostnames[0].routing and not prepared.connection_requested
        assert ready_mail == []

        switching = service.connect(actor, prepared.id, prepared.revision)
        assert switching.connection_requested and switching.hostnames[0].routing
        service.reconcile()
        assert service.get(actor, draft.id).hostnames[0].serving
        service.check(actor, draft.id)
        assert ready_mail == [("owner@example.com", hostname)]

        # Disabled hosting pauses unfinished setup, rejects new work, keeps
        # connected hostnames recovering, and fences off/on stale leases.
        app_group_id = draft.id
        seed_app(database, workspace_id, user_id, "app_race", 21001)
        seed_app(database, workspace_id, user_id, "app_pending", 21002)
        unfinished = service.add(
            actor, AddRequest(hostname="unfinished-example.com"),
        )
        race = service.add(actor, AddRequest(hostname="race-example.com"))
        dns.txt[claim_record_name("race-example.com")] = [race.claim.value]
        dns.addrs["race-example.com"] = ["1.1.1.1"]
        race_verified = service.verify_ownership(
            actor, race.id, race.revision,
        )
        race_prepared = service.prepare(
            actor, race_verified.id, race_verified.revision, "app_race",
        )
        race_connected = service.connect(
            actor, race_prepared.id, race_prepared.revision,
        )
        assert race_connected.connection_requested
        pending = service.add(actor, AddRequest(hostname="pending-example.com"))
        dns.txt[claim_record_name("pending-example.com")] = [pending.claim.value]
        pending_verified = service.verify_ownership(
            actor, pending.id, pending.revision,
        )
        pending_prepared = service.prepare(
            actor, pending_verified.id, pending_verified.revision, "app_pending",
        )
        disconnected_domain = service.get(actor, live.id)

        set_domains_allowed(database, workspace_id, False)
        with pytest.raises(Problem) as blocked_add:
            service.add(actor, AddRequest(hostname="blocked-example.com"))
        assert blocked_add.value.code == Code.HOSTING_DISABLED
        with pytest.raises(Problem) as blocked_verify:
            service.verify_ownership(
                actor, unfinished.id, unfinished.revision,
            )
        assert blocked_verify.value.code == Code.HOSTING_DISABLED
        with pytest.raises(Problem) as blocked_prepare:
            service.prepare(
                actor, disconnected_domain.id, disconnected_domain.revision,
                "app_site",
            )
        assert blocked_prepare.value.code == Code.HOSTING_DISABLED
        with pytest.raises(Problem) as blocked_connect:
            service.connect(actor, pending.id, pending_prepared.revision)
        assert blocked_connect.value.code == Code.HOSTING_DISABLED
        paused_view = service.get(actor, pending.id)
        assert paused_view.paused and not paused_view.can_connect

        clock[0] = clock[0] + timedelta(hours=1, minutes=1)
        creates = provider.creates
        service.reconcile()
        assert provider.creates == creates
        assert service.get(actor, app_group_id).hostnames[0].serving

        # Connected recovery continues while disabled after route evidence closes.
        saved_addresses = dns.addrs.pop("app.example.net")
        clock[0] = clock[0] + timedelta(hours=1, minutes=1)
        service.reconcile()
        assert not service.get(actor, app_group_id).hostnames[0].serving
        dns.addrs["app.example.net"] = saved_addresses
        clock[0] = clock[0] + timedelta(minutes=10)
        service.reconcile()
        assert service.get(actor, app_group_id).hostnames[0].serving

        # Turning hosting off and on during provider work must not let the
        # old lease activate; the provider ID is retained and fresh work succeeds.
        set_domains_allowed(database, workspace_id, True)
        original_create = provider.create
        toggled = []

        def create_and_toggle(request):
            registration = original_create(request)
            if request.hostname == "race-example.com" and not toggled:
                toggled.append(True)
                set_domains_allowed(database, workspace_id, False)
                set_domains_allowed(database, workspace_id, True)
            return registration

        provider.create = create_and_toggle
        clock[0] = clock[0] + timedelta(hours=1, minutes=1)
        service.reconcile()
        provider.create = original_create
        assert toggled
        raced = store.group(workspace_id, race.id)
        assert raced.hostnames[0].provider_hostname_id
        assert raced.hostnames[0].serving_evidence_at is None
        clock[0] = clock[0] + timedelta(hours=1, minutes=1)
        service.reconcile()
        assert service.get(actor, race.id).hostnames[0].serving
        with database.read() as session:
            events = session.scalars(
                select(models.WorkspaceAdminEvent).order_by(models.WorkspaceAdminEvent.id)
            ).all()
            automatic = [event for event in events if event.action == "domain_verified_automatically"]
            assert len(automatic) == 1 and hostname in automatic[0].detail
            assert sum(event.action == "domain_added" and draft.id in event.detail for event in events) == 1
            assert all(draft.claim.value not in event.detail for event in events)
            changes = [
                project_history(event, "owner@example.com") for event in events
                if event.action == "domain_serving_changed"
            ]
            selected = [event for event in changes if event["domain_group_id"] == app_group_id]
            assert [(event["before"]["serving"], event["after"]["serving"]) for event in selected] == [
                ("pending", "serving"), ("serving", "suspended"), ("suspended", "serving"),
            ]
            assert all(event["hostname"] == hostname and event["source"] == "system" for event in selected)
            assert len([event for event in changes if event["domain_group_id"] == race.id]) == 1

        before_handover = store.binding_by_hostname(hostname, clock[0])
        with database.write() as session:
            recipient = models.User(
                email="new-creator@example.com", workspace_id=workspace_id,
                created_at=stamp(clock[0]),
            )
            session.add(recipient)
            session.flush()
            control, _, _ = new_control_session(recipient.id, clock[0])
            session.add(control)
            replacement_actor = Actor(workspace_id, recipient.id, control.id)
            assert "app_site" in transfer_member_apps(
                session, workspace_id, user_id, recipient.id, clock[0],
            )
        after_handover = store.binding_by_hostname(hostname, clock[0])
        assert (after_handover.app_id, after_handover.generation) == (
            before_handover.app_id, before_handover.generation,
        )
        assert service.get(replacement_actor, draft.id).hostnames[0].serving
    finally:
        database.close()
