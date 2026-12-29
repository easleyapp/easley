import hashlib
import json
import os
import shutil
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta
from threading import Barrier, Lock
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from easley_core.apps import submissions as submissions_module
from easley_core.apps.submissions import (
    BeginRequest,
    CancelRequest,
    Change,
    StageFile,
    SubmissionActor,
    SubmissionError,
    SubmissionService,
    WriteRequest,
    _reserve_for,
)
from easley_core.config import default_source_submission
from easley_core.store.database import Database
from easley_core.store.models import SubmissionCleanupTask, SubmissionOperation

pytestmark = pytest.mark.p3


def fixture_clock(core_sample):
    metadata = json.loads((core_sample / "credentials.json").read_text())
    base = datetime.fromisoformat(metadata["generated_at"].replace("Z", "+00:00"))
    return metadata, (lambda: base + timedelta(minutes=30))


def member(metadata):
    row = next(item for item in metadata["users"] if item["email"] == "member@acme.test")
    return SubmissionActor(row["workspace_id"], row["id"])


def other_workspace_member(metadata):
    row = next(item for item in metadata["users"] if item["email"] == "dev@studio.test")
    return SubmissionActor(row["workspace_id"], row["id"])


def report_app(metadata):
    return next(item for item in metadata["apps"] if item["name"] == "acme-report")


def copied_database(core_sample, tmp_path):
    path = tmp_path / "core.db"
    shutil.copy2(core_sample / "core.db", path)
    return Database(path)


def test_staged_write_preserves_bytes_and_replays_one_receipt(core_sample, tmp_path):
    metadata, now = fixture_clock(core_sample)
    database = copied_database(core_sample, tmp_path)
    submissions = tmp_path / "submissions"
    service = SubmissionService(database, submissions, now=now)
    actor = member(metadata)
    app = report_app(metadata)
    try:
        begin = service.begin(
            actor,
            BeginRequest(
                app_id=app["id"],
                base_version=app["current_version"],
                request_id="persist-begin",
                request_created_at=now(),
                mode="full",
            ),
        )
        changes = [
            Change("put_file", "hello.txt", "hello\n", "utf8"),
            Change("put_file", "logo.png", "iVBORw0KGgo=", "base64"),
        ]
        write = service.write(
            actor,
            WriteRequest(begin.operation_id, begin.revision, "persist-write", changes),
        )
        assert [item.type for item in write.results] == ["put_file", "put_file"]
        operation = service._load(begin.operation_id)
        tree = json.loads(operation.tree_metadata)
        assert set(tree["files"]) == {"hello.txt", "logo.png"}
        object_dir = submissions / "ops" / begin.operation_id / "objects"
        assert set(os.listdir(object_dir)) == {
            tree["files"]["hello.txt"]["object"],
            tree["files"]["logo.png"]["object"],
        }
        hello_object = object_dir / tree["files"]["hello.txt"]["object"]
        assert hello_object.read_bytes() == b"hello\n"
        assert os.stat(hello_object).st_mode & 0o777 == 0o600
        assert service.read_staged(
            actor, begin.operation_id, write.revision, "hello.txt"
        ).file.content == "hello\n"

        replay = service.write(
            actor,
            WriteRequest(begin.operation_id, begin.revision, "persist-write", changes),
        )
        assert replay.replayed
        assert replay.revision == write.revision
        assert len(os.listdir(object_dir)) == 2

        with pytest.raises(SubmissionError) as reused:
            service.write(
                actor,
                WriteRequest(
                    begin.operation_id,
                    write.revision,
                    "persist-write",
                    [Change("put_file", "hello.txt", "changed\n", "utf8")],
                ),
            )
        assert reused.value.code == "request_id_reused"

        hello_object.write_bytes(b"HELLO\n")
        with pytest.raises(SubmissionError) as corrupt:
            service.read_staged(
                actor, begin.operation_id, write.revision, "hello.txt"
            )
        assert corrupt.value.code == "staged_source_unavailable"
    finally:
        database.close()


def test_begin_binds_workspace_and_base_and_cancel_owns_payload_cleanup(core_sample, tmp_path):
    metadata, now = fixture_clock(core_sample)
    database = copied_database(core_sample, tmp_path)
    submissions = tmp_path / "submissions"
    service = SubmissionService(database, submissions, now=now)
    actor = member(metadata)
    app = report_app(metadata)
    try:
        with pytest.raises(SubmissionError) as stale:
            service.begin(
                actor,
                BeginRequest(
                    app_id=app["id"],
                    base_version=app["current_version"] + 1,
                    request_id="stale-base",
                    request_created_at=now(),
                    mode="full",
                ),
            )
        assert stale.value.code == "version_conflict"

        with pytest.raises(SubmissionError) as foreign:
            service.begin(
                other_workspace_member(metadata),
                BeginRequest(
                    app_id=app["id"],
                    base_version=app["current_version"],
                    request_id="foreign-begin",
                    request_created_at=now(),
                    mode="full",
                ),
            )
        assert foreign.value.code == "app_not_found"

        begin = service.begin(
            actor,
            BeginRequest(
                app_id=app["id"],
                base_version=app["current_version"],
                request_id="cleanup-begin",
                request_created_at=now(),
                mode="full",
            ),
        )
        write = service.write(
            actor,
            WriteRequest(
                begin.operation_id,
                begin.revision,
                "cleanup-write",
                [Change("put_file", "WORK.md", "work\n", "utf8")],
            ),
        )
        cancelled = service.cancel(
            actor,
            CancelRequest(begin.operation_id, write.revision, "cleanup-cancel"),
        )
        assert cancelled.state == "cancelled"
        assert (submissions / "ops" / begin.operation_id).exists()

        with database.read() as session:
            operation = session.get(SubmissionOperation, begin.operation_id)
            task = session.scalars(
                select(SubmissionCleanupTask).where(
                    SubmissionCleanupTask.operation_id == begin.operation_id
                )
            ).one()
            assert operation.payload_cleanup == "pending"
            assert operation.reserved_bytes == 0
            assert task.state == "pending"
            assert task.reclaim_bytes > 0
            assert task.reclaim_objects > 0

        report = service.run_cleanup(limit=1000)
        assert report.completed >= 1
        assert not (submissions / "ops" / begin.operation_id).exists()
        with database.read() as session:
            operation = session.get(SubmissionOperation, begin.operation_id)
            assert operation.payload_cleanup == "complete"
            assert operation.occupied_bytes == 0
            assert operation.occupied_objects == 0
    finally:
        database.close()




@pytest.fixture
def harness(core_sample, tmp_path):
    metadata, now = fixture_clock(core_sample)
    path = tmp_path / "core.db"
    shutil.copy2(core_sample / "core.db", path)
    database = Database(path)
    submissions = tmp_path / "submissions"
    try:
        yield SimpleNamespace(
            database=database,
            path=path,
            submissions=submissions,
            actor=member(metadata),
            app=report_app(metadata),
            now=now,
            service=SubmissionService(database, submissions, now=now),
        )
    finally:
        database.close()


def begin(
    service, actor, app, request_id, created_at, *, available_bytes=None, **options
):
    return service.begin(
        actor,
        BeginRequest(
            app["id"], app["current_version"], request_id, created_at, **options
        ),
        available_bytes=available_bytes,
    )


def denied_begin(
    service, actor, app, request_id, created_at, *, code="staging_unavailable",
    available_bytes=None, **options,
):
    with pytest.raises(SubmissionError) as failed:
        begin(
            service, actor, app, request_id, created_at,
            available_bytes=available_bytes, **options,
        )
    assert failed.value.code == code
    return failed.value


def write(service, actor, operation_id, revision, request_id, *changes):
    return service.write(
        actor, WriteRequest(operation_id, revision, request_id, list(changes))
    )


def operation_count(database):
    with database.read() as session:
        return session.scalar(
            select(func.count()).select_from(SubmissionOperation)
        ) or 0


def outstanding_reserved(database):
    with database.read() as session:
        return session.scalar(
            select(func.coalesce(func.sum(SubmissionOperation.reserved_bytes), 0))
            .where(SubmissionOperation.payload_cleanup != "complete")
        ) or 0


def limited_service(harness, **overrides):
    return SubmissionService(
        harness.database,
        harness.submissions,
        limits=replace(default_source_submission(), **overrides),
        now=harness.now,
    )


def test_capacity_floor_boundaries_and_reservations(harness):
    h = harness
    reserved, _ = _reserve_for("full", h.service._limits)
    count = operation_count(h.database)
    outstanding = outstanding_reserved(h.database)
    for floor, available in (
        (1000, outstanding + reserved + 999),
        (0, outstanding + reserved - 1),
    ):
        service = limited_service(h, min_free_bytes=floor)
        service._available_bytes = lambda value=available: value
        failure = denied_begin(
            service, h.actor, h.app, f"short-{floor}", h.now()
        )
        assert failure.retryable
        assert operation_count(h.database) == count
        assert not (h.submissions / "ops").exists()

    zero = limited_service(h, min_free_bytes=0)
    zero._available_bytes = lambda: outstanding + reserved
    exact = begin(zero, h.actor, h.app, "zero-exact", h.now())
    assert zero._load(exact.operation_id).reserved_bytes == reserved
    denied_begin(zero, h.actor, h.app, "outstanding-short", h.now())

    impossible = limited_service(h, min_free_bytes=1 << 62)
    impossible._available_bytes = (
        lambda: outstanding + 2 * reserved + (1 << 61)
    )
    denied_begin(impossible, h.actor, h.app, "impossible-floor", h.now())
    assert operation_count(h.database) == count + 1


def test_capacity_retry_reuses_reservation_and_checks_expiry(harness):
    h = harness
    clock = {"now": h.now()}
    service = SubmissionService(
        h.database, h.submissions, now=lambda: clock["now"]
    )
    count = operation_count(h.database)
    measurements = []

    def measure():
        measurements.append(1)
        return 1 << 50

    def fail_measure():
        raise OSError("private staging measurement")

    request_id, created_at = "reuse-reservation", clock["now"]
    first = begin(
        service, h.actor, h.app, request_id, created_at,
        available_bytes=measure,
    )
    retry = begin(
        service, h.actor, h.app, request_id, created_at,
        available_bytes=fail_measure,
    )
    assert retry.replayed and retry.operation_id == first.operation_id
    assert len(measurements) == 1
    assert operation_count(h.database) == count + 1
    denied_begin(
        service, h.actor, h.app, request_id, created_at,
        code="request_id_reused", mode="incremental",
        available_bytes=fail_measure,
    )
    assert len(measurements) == 1

    service.cancel(
        h.actor,
        CancelRequest(first.operation_id, first.revision, "expire-cancel"),
    )
    clock["now"] += timedelta(days=8)
    denied_begin(
        service, h.actor, h.app, request_id, created_at,
        code="operation_expired", available_bytes=fail_measure,
    )
    assert len(measurements) == 1


def test_capacity_charges_recovery_work_and_cleanup_releases_it(harness):
    h = harness
    service = limited_service(h, min_free_bytes=0)
    reserved, _ = _reserve_for("full", service._limits)
    count = operation_count(h.database)
    available = outstanding_reserved(h.database) + reserved
    service._available_bytes = lambda: available
    first = begin(service, h.actor, h.app, "recovery-reservation", h.now())
    service.terminate(first.operation_id, "finalizing")
    service.terminate(first.operation_id, "recovery_required")
    operation = service._load(first.operation_id)
    assert operation.reserved_bytes == reserved
    assert operation.payload_cleanup == "pinned"
    denied_begin(service, h.actor, h.app, "blocked-by-recovery", h.now())
    assert operation_count(h.database) == count + 1

    service.terminate(
        first.operation_id, "failed",
        schedule_cleanup=True, payload_ref=first.operation_id,
    )
    assert service.run_cleanup(limit=100).completed >= 1
    assert service._load(first.operation_id).payload_cleanup == "complete"
    second = begin(service, h.actor, h.app, "after-cleanup", h.now())
    assert second.operation_id != first.operation_id
    assert operation_count(h.database) == count + 2


def _barrier_clock(barrier, moment):
    seen = [False]
    guard = Lock()

    def clock():
        with guard:
            first = not seen[0]
            seen[0] = True
        if first:
            barrier.wait(timeout=10)
        return moment

    return clock


def _invoke_begin(service, actor, request):
    try:
        return "ok", service.begin(actor, request)
    except SubmissionError as error:
        return "error", error


def _race_pair(harness, available):
    barrier = Barrier(2)
    moment = harness.now()
    second_db = Database(harness.path)
    services = [
        SubmissionService(
            database,
            harness.submissions,
            limits=harness.service._limits,
            now=_barrier_clock(barrier, moment),
            available_bytes=available,
        )
        for database in (harness.database, second_db)
    ]
    return second_db, services, moment


def test_capacity_concurrent_distinct_admissions_compete_for_one_reservation(
    harness,
):
    h = harness
    reserved, _ = _reserve_for("full", h.service._limits)
    count = operation_count(h.database)
    available = outstanding_reserved(h.database) + reserved
    second_db, services, moment = _race_pair(h, lambda: available)
    try:
        requests = [
            BeginRequest(h.app["id"], h.app["current_version"], name, moment)
            for name in ("race-admission-a", "race-admission-b")
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(_invoke_begin, service, h.actor, request)
                for service, request in zip(services, requests, strict=True)
            ]
            outcomes = [future.result(timeout=15) for future in futures]
        successes = [value for kind, value in outcomes if kind == "ok"]
        failures = [value for kind, value in outcomes if kind == "error"]
        assert len(successes) == len(failures) == 1
        assert failures[0].code == "staging_unavailable"
        assert failures[0].retryable
        assert operation_count(h.database) == count + 1
    finally:
        second_db.close()


def test_concurrent_same_request_retry_does_not_measure_again(harness):
    h = harness
    reserved, _ = _reserve_for("full", h.service._limits)
    count = operation_count(h.database)
    available = outstanding_reserved(h.database) + reserved
    measurements = []
    guard = Lock()

    def measure():
        with guard:
            measurements.append(1)
        return available

    second_db, services, moment = _race_pair(h, measure)
    try:
        request = BeginRequest(
            h.app["id"], h.app["current_version"], "race-same-retry", moment
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(_invoke_begin, service, h.actor, request)
                for service in services
            ]
            outcomes = [future.result(timeout=15) for future in futures]
        assert [kind for kind, _ in outcomes] == ["ok", "ok"]
        results = [value for _, value in outcomes]
        assert results[0].operation_id == results[1].operation_id
        assert sorted(result.replayed for result in results) == [False, True]
        assert len(measurements) == 1
        assert operation_count(h.database) == count + 1
    finally:
        second_db.close()


def test_declare_file_repeats_assertions_and_rejects_conflicts(harness):
    h = harness
    digest = hashlib.sha256(b"hello").hexdigest()

    def declaration(size=5, sha=digest):
        return Change(
            "declare_file", "config/settings.txt",
            expected_size=size, expected_sha256=sha,
        )

    begun = begin(h.service, h.actor, h.app, "declare-begin", h.now())
    op = begun.operation_id
    baseline = h.service._load(op)
    baseline_accounting = (baseline.occupied_bytes, baseline.occupied_objects)
    first = write(h.service, h.actor, op, 0, "declare-1", declaration())
    assert first.revision == 1
    expected = {"expected_size": 5, "expected_sha256": digest}
    tree = json.loads(h.service._load(op).tree_metadata)
    assert tree["declarations"] == {"config/settings.txt": expected}

    replay = write(h.service, h.actor, op, 0, "declare-1", declaration())
    assert replay.replayed and replay.revision == first.revision
    repeated = write(
        h.service, h.actor, op, first.revision, "declare-2", declaration()
    )
    current = repeated.revision
    operation = h.service._load(op)
    assert json.loads(operation.tree_metadata)["declarations"] == {
        "config/settings.txt": expected
    }
    assert (operation.occupied_bytes, operation.occupied_objects) == baseline_accounting

    for request_id, change in (
        ("declare-size", declaration(size=6)),
        ("declare-hash", declaration(sha="a" * 64)),
    ):
        with pytest.raises(SubmissionError) as conflict:
            write(h.service, h.actor, op, current, request_id, change)
        assert conflict.value.code == "invalid_request"
    assert json.loads(h.service._load(op).tree_metadata)["declarations"] == {
        "config/settings.txt": expected
    }

    opened = write(
        h.service, h.actor, op, current, "pending-open",
        Change("open_file", "pending.txt", expected_size=3),
    )
    current = opened.revision
    with pytest.raises(SubmissionError) as unfinished:
        write(
            h.service, h.actor, op, current, "declare-unfinished",
            Change("declare_file", "pending.txt"),
        )
    assert unfinished.value.code == "upload_incomplete"
    completed = write(
        h.service, h.actor, op, current, "complete-file",
        Change("put_file", "done.txt", "done\n", "utf8"),
    )
    current = completed.revision
    with pytest.raises(SubmissionError) as already_complete:
        write(
            h.service, h.actor, op, current, "declare-complete",
            Change("declare_file", "done.txt"),
        )
    assert already_complete.value.code == "invalid_request"
    with pytest.raises(SubmissionError) as stale:
        write(
            h.service, h.actor, op, current - 1, "declare-stale",
            Change("declare_file", "stale.txt"),
        )
    assert stale.value.code == "submission_revision_conflict"
    with pytest.raises(SubmissionError) as reused:
        write(
            h.service, h.actor, op, current, "declare-1",
            Change("declare_file", "other.txt"),
        )
    assert reused.value.code == "request_id_reused"

    incremental = begin(
        h.service, h.actor, h.app, "declare-incremental", h.now(),
        mode="incremental",
        base_files=[
            StageFile("Dockerfile", b"FROM scratch\n"),
            StageFile("app.py", b"print('ok')\n"),
        ],
    )
    with pytest.raises(SubmissionError) as incremental_error:
        write(
            h.service, h.actor, incremental.operation_id, incremental.revision,
            "declare-incremental-write", Change("declare_file", "new.txt"),
        )
    assert incremental_error.value.code == "invalid_request"

    uploaded = write(
        h.service, h.actor, op, current, "valid-upload",
        Change(
            "put_file", "config/settings.txt", "hello", "utf8",
            expected_size=5, expected_sha256=digest,
        ),
    )
    assert uploaded.results[0].sha256 == digest
    operation = h.service._load(op)
    tree = json.loads(operation.tree_metadata)
    assert "config/settings.txt" in tree["files"]
    assert "config/settings.txt" not in tree.get("declarations", {})
    assert operation.occupied_bytes > baseline_accounting[0]


def test_credential_paths_refused_for_new_staged_writes(harness):
    h = harness
    secret = "synthetic-secret-token-value"
    digest = hashlib.sha256(secret.encode()).hexdigest()
    begun = begin(h.service, h.actor, h.app, "credential-begin", h.now())
    op = begun.operation_id
    baseline = h.service._load(op)
    attempts = (
        ("cred-declare", Change(
            "declare_file", ".netrc",
            expected_size=len(secret), expected_sha256=digest,
        )),
        ("cred-put", Change(
            "put_file", ".netrc", secret, "utf8",
            expected_size=len(secret), expected_sha256=digest,
        )),
        ("cred-open", Change(
            "open_file", ".ssh/id_rsa", expected_size=len(secret),
        )),
        ("cred-patch", Change(
            "patch_file", ".netrc", expected_sha256=digest,
            replacements=(submissions_module.Replacement("a", "b"),),
        )),
    )
    for request_id, change in attempts:
        with pytest.raises(SubmissionError) as refused:
            write(h.service, h.actor, op, 0, request_id, change)
        assert refused.value.code == "invalid_request"
        assert change.path in refused.value.message
        assert secret not in refused.value.message
    operation = h.service._load(op)
    assert operation.revision == 0
    tree = json.loads(operation.tree_metadata)
    assert not tree.get("files") and not tree.get("declarations")
    assert not json.loads(operation.upload_metadata).get("uploads")
    assert (operation.occupied_bytes, operation.occupied_objects) == (
        baseline.occupied_bytes, baseline.occupied_objects
    )
    allowed = write(
        h.service, h.actor, op, 0, "cred-example-ok",
        Change("put_file", "config/.env.example", "API_TOKEN=example\n", "utf8"),
    )
    assert allowed.results[0].path == "config/.env.example"


def test_armored_private_key_cannot_be_written_or_completed(harness):
    h = harness
    header = "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    file = "private.pem"
    begun = begin(h.service, h.actor, h.app, "private-pem", h.now())
    op = begun.operation_id
    with pytest.raises(SubmissionError, match="Credential files"):
        write(h.service, h.actor, op, 0, "private-put", Change("put_file", file, header, "utf8"))
    opened = write(h.service, h.actor, op, 0, "private-open", Change("open_file", file))
    upload_id = opened.results[0].upload_id
    first = write(
        h.service, h.actor, op, opened.revision, "private-prefix",
        Change("write_chunk", upload_id=upload_id, content=header[:12], encoding="utf8", offset=0),
    )
    with pytest.raises(SubmissionError, match="Credential files"):
        write(
            h.service, h.actor, op, first.revision, "private-complete",
            Change(
                "write_chunk", upload_id=upload_id, content=header[12:],
                encoding="utf8", offset=12, complete=True,
            ),
        )
    assert h.service._load(op).revision == first.revision
    assert not json.loads(h.service._load(op).tree_metadata).get("files")
