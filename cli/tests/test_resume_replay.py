"""Resume a partially uploaded deployment through a fake API."""

import io
import json
import multiprocessing
import shutil
import stat
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from easley_cli import api, auth, commands, deploy
from easley_cli.errors import WaitTimeout
from easley_cli.transport import Response, TransportError


class StaticToken:
    def __init__(self, token):
        self.token = token

    def access_token(self):
        return self.token


class FakeAPI:
    """In-memory /api/v1 server seeded with a partial deployment."""

    def __init__(self, manifest):
        self.manifest = manifest
        partial = manifest["partial_deployment"]
        self.server_seed = partial["server_seed"]
        self.app_id = partial["app_id"]
        self.submission_id = partial["submission_id"]
        self.revision = partial["submission_revision"]
        self.base_version = partial["base_version"]
        self.files = {
            entry["path"]: {
                "path": entry["path"],
                "size": entry["size"],
                "sha256": entry["sha256"],
            }
            for entry in self.server_seed["completed_files"]
        }
        self.hashes = {entry["path"]: entry for entry in partial["files"]}
        readme = next(
            upload
            for upload in self.server_seed["uploads"]
            if upload["path"] == "README.md"
        )
        self.uploads = {
            "README.md": {
                "upload_id": readme["upload_id"],
                "path": "README.md",
                "offset": readme["offset"],
                "expected_size": readme["expected_size"],
            }
        }
        self.app = dict(self.server_seed["app"])
        self.opened = []
        self.appends = []
        self.validated = []
        self.publishes = []
        self.beginnings = 0
        self.creations = 0
        self.running_polls = 0
        self.fail_after_publish = False
        self.fail_next_app_read = False

    def _json(self, value, status=200):
        return Response(
            status=status,
            headers={"Content-Type": "application/json"},
            body=json.dumps(value).encode(),
        )

    def _inspection(self, section):
        return self._json(
            {
                "submission_id": self.submission_id,
                "app_id": self.app_id,
                "mode": "full",
                "state": "open",
                "submission_revision": self.revision,
                "base_version": self.base_version,
                "files": list(self.files.values()) if section == "files" else [],
                "uploads": list(self.uploads.values()) if section == "uploads" else [],
                "complete": True,
                "items_total": len(self.files) + len(self.uploads),
            }
        )

    def __call__(self, method, url, headers, body, timeout):
        parts = urlsplit(url)
        path = parts.path
        assert path.startswith("/api/v1"), path
        path = path[len("/api/v1") :]
        query = {key: values[0] for key, values in parse_qs(parts.query).items()}
        if method == "GET" and path == "/capabilities":
            return self._json(
                {
                    "api_version": "v1",
                    "audience": self.manifest["server"] + "/api",
                    "scopes": ["apps:read", "apps:manage"],
                    "source": {
                        "dockerfile": "Dockerfile",
                        "dockerignore": ".dockerignore",
                        "required": True,
                    },
                    "limits": {
                        "max_upload_chunk_bytes": 16384,
                        "max_files": 50000,
                        "max_file_bytes": 1048576,
                        "max_total_bytes": 16777216,
                    },
                }
            )
        if method == "GET" and path == f"/apps/{self.app_id}":
            if self.fail_next_app_read:
                self.fail_next_app_read = False
                raise TransportError("connection reset after operation")
            return self._json(self.app)
        if method == "GET" and path == f"/submissions/{self.submission_id}":
            return self._inspection(query.get("section", "files"))
        if method == "POST" and path == f"/submissions/{self.submission_id}/files":
            request = json.loads(body)
            self.opened.append(request)
            upload_id = "up_" + str(len(self.opened)).zfill(32)
            self.uploads[request["path"]] = {
                "upload_id": upload_id,
                "path": request["path"],
                "offset": 0,
                "expected_size": request["expected_size"],
            }
            self.revision += 1
            return self._json(
                {
                    "submission_id": self.submission_id,
                    "submission_revision": self.revision,
                    "upload_id": upload_id,
                    "path": request["path"],
                    "replayed": False,
                }
            )
        if method == "PUT" and path.startswith(
            f"/submissions/{self.submission_id}/uploads/"
        ):
            upload_id = path.rsplit("/", 1)[-1]
            upload = next(
                item for item in self.uploads.values() if item["upload_id"] == upload_id
            )
            assert int(query["offset"]) == upload["offset"]
            assert body
            upload["offset"] += len(body)
            self.appends.append(
                {
                    "path": upload["path"],
                    "offset": int(query["offset"]),
                    "length": len(body),
                    "complete": query["complete"] == "true",
                }
            )
            self.revision += 1
            complete = query["complete"] == "true"
            if complete:
                assert upload["offset"] == upload["expected_size"]
                entry = self.hashes[upload["path"]]
                self.files[upload["path"]] = dict(entry)
                self.uploads.pop(upload["path"], None)
            return self._json(
                {
                    "submission_id": self.submission_id,
                    "submission_revision": self.revision,
                    "upload_id": upload_id,
                    "next_offset": upload["offset"],
                    "complete": complete,
                    "replayed": False,
                }
            )
        if method == "POST" and path == f"/submissions/{self.submission_id}/validate":
            request = json.loads(body)
            self.validated.append(request)
            assert request["expected_revision"] == self.revision
            return self._json(
                {
                    "submission_id": self.submission_id,
                    "submission_revision": self.revision,
                    "success": True,
                    "issues": [],
                    "complete": True,
                    "items_total": len(self.files),
                }
            )
        if method == "POST" and path == f"/submissions/{self.submission_id}/publish":
            request = json.loads(body)
            assert request["expected_revision"] == self.revision
            self.publishes.append(request)
            self.app = dict(self.app)
            self.app["source_version"] = self.base_version + 1
            self.app["status"] = "running"
            self.app["desired"] = "running"
            self.app["availability"] = "running"
            published_app = dict(self.app)
            published_app["active_version"] = self.base_version
            self.app["active_version"] = self.base_version + 1
            if self.fail_after_publish:
                self.fail_after_publish = False
                self.fail_next_app_read = True
            return self._json(
                {
                    "submission_id": self.submission_id,
                    "app_id": self.app_id,
                    "version": self.base_version + 1,
                    "replayed": False,
                    "source_outcome": "accepted",
                    "deployment_requested": True,
                    "deployment_operation_id": 9,
                    "app": published_app,
                },
                status=202,
            )
        if method == "GET" and path == f"/apps/{self.app_id}/operations/9":
            if self.running_polls > 0:
                self.running_polls -= 1
                return self._json(
                    {
                        "id": 9,
                        "app_id": self.app_id,
                        "kind": "deploy",
                        "state": "running",
                        "stage": "build",
                        "poll_after_ms": 125,
                        "created_at": "2026-11-30T10:21:00Z",
                    }
                )
            return self._json(
                {
                    "id": 9,
                    "app_id": self.app_id,
                    "kind": "deploy",
                    "state": "completed",
                    "created_at": "2026-11-30T10:21:00Z",
                }
            )
        raise AssertionError(f"unexpected API request: {method} {url}")


@pytest.fixture
def staged_deployment(cli_sample, tmp_path):
    manifest = json.loads((cli_sample / "manifest.json").read_text())
    config_dir = tmp_path / "config"
    shutil.copytree(cli_sample / "config", config_dir)
    fake = FakeAPI(manifest)
    client = api.Client(manifest["server"], StaticToken("fixture-token"), transport=fake)
    deployer = deploy.Deployer(
        api_client=client, config_dir=config_dir, context=manifest["context"],
        root=manifest["project_root"], now=lambda: datetime(2026, 12, 1, tzinfo=UTC),
    )
    store = deploy.StateStore(config_dir)
    key = (manifest["server"], manifest["context"], manifest["project_root"])
    return deployer, client, fake, store, key


def test_invalid_publish_response_keeps_request_until_matching_receipt(
    staged_deployment, monkeypatch,
):
    deployer, client, fake, store, key = staged_deployment
    request = deploy.Request(resume=True, wait=True, timeout=5)
    receipt = None
    accepted = None
    request_ids = []
    monkeypatch.setattr(deploy.time, "sleep", lambda seconds: None)

    def transport(method, url, headers, body, timeout):
        parts = urlsplit(url)
        if parse_qs(parts.query).get("section") == ["receipt"]:
            return fake._json({
                "app_id": fake.app_id, "submission_id": fake.submission_id, "receipt": receipt,
            })
        if method == "POST" and parts.path.endswith("/publish"):
            nonlocal accepted
            request_ids.append(json.loads(body)["request_id"])
            if accepted is None:
                accepted = fake(method, url, headers, body, timeout)
            published = json.loads(accepted.body)
            published["app_id"] = "app_unrelated"
            return fake._json(published, status=202)
        return fake(method, url, headers, body, timeout)

    client.transport = transport
    with pytest.raises(ValueError, match="may have been accepted"):
        deployer.resume(request)
    pending = store.load(*key)
    assert pending.phase != "published"
    assert pending.publish_request_id == fake.publishes[0]["request_id"]
    assert set(request_ids) == {pending.publish_request_id}

    receipt = {
        "method": "publish", "success": True, "app_id": "app_unrelated",
        "version": fake.base_version + 1, "deployment_requested": True,
        "deployment_operation_id": 9,
    }
    with pytest.raises(ValueError, match="resolve persisted publish"):
        deployer.resume(request)
    assert store.load(*key).publish_request_id == pending.publish_request_id

    receipt["app_id"] = fake.app_id
    result = deployer.resume(request)
    assert result.version == fake.base_version + 1
    assert result.check["verified"]
    assert len(fake.publishes) == 1
    assert not store.path(*key).exists()


def test_deploy_can_replace_cancelled_submission_after_remote_source_changes(staged_deployment):
    deployer, client, fake, store, key = staged_deployment
    cancelled = False
    begins = []

    def transport(method, url, headers, body, timeout):
        nonlocal cancelled
        path = urlsplit(url).path
        if method == "POST" and path.endswith("/cancel"):
            cancelled = True
            return fake._json({
                "submission_id": fake.submission_id, "state": "cancelled",
                "submission_revision": fake.revision + 1, "replayed": False,
            })
        if method == "GET" and path.endswith("/" + fake.submission_id) and cancelled:
            return fake._json({
                "app_id": fake.app_id, "submission_id": fake.submission_id,
                "base_version": fake.base_version, "state": "cancelled",
            })
        if method == "POST" and path.endswith("/submissions"):
            begins.append(json.loads(body))
            return fake._json({"error": {"code": "version_conflict"}}, status=409)
        return fake(method, url, headers, body, timeout)

    client.transport = transport
    fake.app["source_version"] = fake.base_version + 1
    request = deploy.Request(
        app_id=fake.app_id, expected_base_version=fake.app["source_version"],
    )
    with pytest.raises(deploy.SourceChanged):
        deployer.deploy(request)
    assert not begins
    assert store.load(*key).submission_id == fake.submission_id

    assert deployer.cancel_submission(fake.submission_id, yes=True).state == "cancelled"
    with pytest.raises(api.ApiError):
        deployer.deploy(request)
    assert [begin["base_version"] for begin in begins] == [fake.app["source_version"]]
    pending = store.load(*key)
    assert pending.begin_request_id == begins[0]["request_id"]
    assert not pending.submission_id


def test_resume_replays_fixture_identities_without_creating_an_app(
    cli_sample, tmp_path, monkeypatch
):
    manifest = json.loads((cli_sample / "manifest.json").read_text())
    config_dir = tmp_path / "config"
    shutil.copytree(cli_sample / "config", config_dir)
    clock = {"now": 0.0}
    sleeps = []

    def monotonic():
        return clock["now"]

    def sleep(delay):
        sleeps.append(delay)
        clock["now"] += delay

    monkeypatch.setattr(deploy.time, "monotonic", monotonic)
    monkeypatch.setattr(deploy.time, "sleep", sleep)
    fake = FakeAPI(manifest)
    client = api.Client(
        manifest["server"], StaticToken("fixture-token"), transport=fake
    )

    def now():
        return datetime(2026, 12, 1, tzinfo=UTC)

    deployer = deploy.Deployer(
        api_client=client,
        config_dir=config_dir,
        context=manifest["context"],
        root=manifest["project_root"],
        progress=io.StringIO(),
        now=now,
    )
    state_path = (
        config_dir
        / "resume"
        / deploy.state_key(
            manifest["server"],
            manifest["context"],
            manifest["project_root"],
        )
    )
    fake.fail_after_publish = True
    fake.running_polls = 1
    try:
        result = deployer.resume(deploy.Request(resume=True, wait=True, timeout=5))
    except Exception as error:
        result = getattr(error, "result", None)
        assert result is not None
    else:
        raise AssertionError("a failed fresh read must be reported unverified")

    assert fake.creations == 0
    assert fake.beginnings == 0
    assert [request["path"] for request in fake.opened] == [
        "notes.txt",
        "web/index.html",
    ]
    pending = {
        entry["path"]: entry["request_id"]
        for entry in fake.server_seed["pending_open_request_ids"]
    }
    for request in fake.opened:
        assert request["request_id"] == pending[request["path"]]

    assert fake.appends[0] == {
        "path": "README.md",
        "offset": 200,
        "length": manifest["partial_deployment"]["files"][2]["size"] - 200,
        "complete": True,
    }
    assert "README.md" not in {request["path"] for request in fake.opened}

    assert len(fake.publishes) == 1
    assert fake.publishes[0]["request_id"].startswith("cli_publish_")
    assert result.version == 4
    assert result.operation is not None
    assert result.operation.id == 9
    assert result.operation.state == "completed"
    assert result.app is None
    assert result.check["fresh"] is False
    assert result.check["verified"] is False
    assert not result.check["serving_version"]
    assert sleeps == [0.125]
    assert state_path.exists()

    resumed = deployer.resume(deploy.Request(resume=True, wait=True, timeout=5))
    assert len(fake.publishes) == 1
    assert resumed.version == 4
    assert resumed.app is not None
    assert resumed.app.source_version == 4
    assert resumed.app.active_version == 4
    assert resumed.operation is not None
    assert resumed.operation.id == 9
    assert resumed.operation.state == "completed"
    assert resumed.check["fresh"] is True
    assert resumed.check["verified"] is True
    assert resumed.check["serving_version"] == 4
    assert not state_path.exists()

    for expected_version, exit_code in (("4", 0), ("3", 5)):
        output = io.StringIO()
        assert commands.main(
            ["--json", "status", "--app", fake.app_id, "--expect-version", expected_version],
            config_dir=config_dir,
            transport=fake,
            now=lambda: datetime(2026, 11, 30, 10, 10, tzinfo=UTC),
            stdout=output,
            stderr=io.StringIO(),
        ) == exit_code
        check = json.loads(output.getvalue())["check"]
        assert check["serving_version"] == 4
        assert check["verified"] == (exit_code == 0)

    clock["now"] = 0.0
    sleeps.clear()
    fake.running_polls = 10
    try:
        deployer.wait_operation(fake.app_id, 9, timeout=0.25)
    except WaitTimeout as error:
        assert error.result is not None
        assert error.result.id == 9
    else:
        raise AssertionError("expected an observation timeout")
    assert sleeps == [0.125, 0.125]


APP_ID = "app_00000000000000000000000000000002"
CLOCK_START = datetime(2026, 11, 30, 10, 5, tzinfo=UTC)


class Clock:
    def __init__(self, value=CLOCK_START):
        self.value = value

    def __call__(self):
        return self.value

    def advance(self, seconds=1):
        self.value += timedelta(seconds=seconds)


class NoRead:
    def read(self, *args, **kwargs):
        raise AssertionError("the command must not prompt for input")


def _config_dir(cli_sample, tmp_path, name="config"):
    destination = tmp_path / name
    shutil.copytree(cli_sample / "config", destination)
    return destination


def _server(cli_sample):
    return json.loads((cli_sample / "manifest.json").read_text())["server"]


def _json_response(value, status=200):
    return Response(
        status=status,
        headers={"Content-Type": "application/json"},
        body=json.dumps(value).encode(),
    )


def _error_response(status, code, message="safe failure", *, retryable=False):
    return _json_response(
        {
            "error": {
                "code": code,
                "message": message,
                "retryable": retryable,
                "request_id": "req_lifecycle",
            }
        },
        status,
    )


def _operation(operation_id, kind="stop", state="queued", source_version=3):
    return _json_response(
        {
            "id": operation_id,
            "app_id": APP_ID,
            "kind": kind,
            "state": state,
            "source_version": source_version,
            "created_at": "2026-11-30T10:05:00Z",
        }
    )


def _app_payload(
    control_revision=1,
    source_version=5,
    active_version=5,
    availability="running",
):
    return {
        "app_id": APP_ID,
        "name": "lifecycle-fixture",
        "url": f"https://{APP_ID}.example.test",
        "status": availability,
        "desired": "running",
        "availability": availability,
        "public": False,
        "source_version": source_version,
        "active_version": active_version,
        "control_revision": control_revision,
    }


class LifecycleTransport:
    def __init__(self, app=None):
        self.lock = threading.Lock()
        self.app = app or _app_payload()
        self.action_requests = []
        self.restore_requests = []
        self.operation_requests = []
        self.app_reads = 0
        self.operation_reads = 0
        self.action_handler = None
        self.restore_handler = None
        self.app_handler = None
        self.operation_handler = None
        self.operation = {
            "id": 41,
            "app_id": APP_ID,
            "kind": "stop",
            "state": "queued",
            "source_version": 3,
            "created_at": "2026-11-30T10:05:00Z",
        }

    def _record(self, items, value):
        with self.lock:
            items.append(value)
            return len(items)

    def __call__(self, method, url, headers, body, timeout):
        parts = urlsplit(url)
        path = parts.path
        assert path.startswith("/api/v1"), path
        path = path[len("/api/v1") :]
        payload = json.loads(body) if body else {}
        if method == "GET" and path == f"/apps/{APP_ID}":
            with self.lock:
                self.app_reads += 1
                app = dict(self.app)
            if self.app_handler is not None:
                return self.app_handler(self, app)
            return _json_response(app)
        for action in ("start", "stop", "retry", "delete"):
            if method == "POST" and path == f"/apps/{APP_ID}/{action}":
                item = {"action": action, "payload": payload, "url": url}
                self._record(self.action_requests, item)
                if self.action_handler is not None:
                    return self.action_handler(self, item)
                return _operation(41, action)
        if method == "POST" and path == f"/apps/{APP_ID}/restore":
            item = {"payload": payload, "url": url}
            self._record(self.restore_requests, item)
            if self.restore_handler is not None:
                return self.restore_handler(self, item)
            return _json_response(
                {
                    "submission_id": "sub_restore",
                    "app_id": APP_ID,
                    "version": 6,
                    "replayed": False,
                    "source_outcome": "accepted",
                    "deployment_requested": True,
                    "deployment_operation_id": 51,
                },
                status=202,
            )
        if method == "GET" and path.startswith(f"/apps/{APP_ID}/operations/"):
            operation_id = int(path.rsplit("/", 1)[-1])
            item = {"operation_id": operation_id}
            self._record(self.operation_requests, item)
            with self.lock:
                self.operation_reads += 1
            if self.operation_handler is not None:
                return self.operation_handler(self, operation_id)
            return _json_response(self.operation)
        raise AssertionError(f"unexpected request {method} {url}")


def _run_cli(config_dir, transport, args, clock, *, stdin=None):
    out = io.StringIO()
    err = io.StringIO()
    code = commands.main(
        args,
        stdout=out,
        stderr=err,
        stdin=stdin or NoRead(),
        config_dir=config_dir,
        transport=transport,
        now=clock,
    )
    return code, out.getvalue(), err.getvalue()


def _action_path(config_dir, cli_sample, *, context="default", action="stop"):
    return (
        Path(config_dir)
        / "actions"
        / deploy.action_key(_server(cli_sample), context, APP_ID, action)
    )


def _intent_mapping(item):
    return {
        "version": 1,
        "server": item["server"],
        "context": item["context"],
        "app_id": item["app_id"],
        "action": item["action"],
        "expected_revision": item["expected_revision"],
        "request_id": item["request_id"],
        "request_created_at": item["request_created_at"],
    }


def _no_sleep(monkeypatch):
    monkeypatch.setattr(deploy.time, "sleep", lambda delay: None)


def test_lifecycle_definite_rejection_retires_intent_and_recovers_automatically(
    cli_sample, tmp_path, monkeypatch,
):
    _no_sleep(monkeypatch)
    config_dir = _config_dir(cli_sample, tmp_path)
    clock = Clock()
    transport = LifecycleTransport()

    def action_handler(api, item):
        revision = item["payload"]["expected_revision"]
        if revision == 1:
            return _error_response(
                409,
                "version_conflict",
                "The app changed since this request; reload and try again.",
            )
        return _operation(41, item["action"])

    transport.action_handler = action_handler
    path = _action_path(config_dir, cli_sample)

    code, out, err = _run_cli(
        config_dir, transport, ["--json", "stop", "--app", APP_ID], clock
    )
    assert code == 5
    body = json.loads(out)
    assert body["ok"] is False
    assert body["error"]["code"] == "version_conflict"
    assert body["error"]["request_id"] == "req_lifecycle"
    assert len(transport.action_requests) == 1
    first = transport.action_requests[0]["payload"]
    assert first["expected_revision"] == 1
    assert first["request_id"].startswith("cli_stop_")
    assert first["request_created_at"] == "2026-11-30T10:05:00Z"
    assert not path.exists()

    transport.app["control_revision"] = 2
    clock.advance(1)
    code, out, err = _run_cli(
        config_dir, transport, ["--json", "stop", "--app", APP_ID], clock
    )
    assert code == 0
    body = json.loads(out)
    assert body["ok"] is True
    assert body["operation_id"] == 41
    assert len(transport.action_requests) == 2
    second = transport.action_requests[1]["payload"]
    assert second["expected_revision"] == 2
    assert second["request_id"] != first["request_id"]
    assert second["request_created_at"] == "2026-11-30T10:05:01Z"
    assert not path.exists()
    assert transport.app_reads == 2


def test_uncertain_action_intent_is_retained_and_replays_exact_identity(
    cli_sample, tmp_path, monkeypatch,
):
    _no_sleep(monkeypatch)
    config_dir = _config_dir(cli_sample, tmp_path)
    clock = Clock()
    transport = LifecycleTransport()
    mode = {"fail": True}

    def action_handler(api, item):
        if mode["fail"]:
            raise TransportError("connection reset while sending stop")
        return _operation(43, item["action"])

    transport.action_handler = action_handler
    path = _action_path(config_dir, cli_sample)
    server = _server(cli_sample)

    code, out, err = _run_cli(
        config_dir, transport, ["--json", "stop", "--app", APP_ID], clock
    )
    assert code == 1
    body = json.loads(out)
    assert body["ok"] is False
    assert "may have been accepted" in body["error"]["message"]
    assert "replay" in body["error"]["message"]
    assert len(transport.action_requests) == 4
    first = transport.action_requests[0]["payload"]
    for attempt in transport.action_requests[1:]:
        assert attempt["payload"] == first
    assert first["expected_revision"] == 1
    assert first["request_created_at"] == "2026-11-30T10:05:00Z"
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    persisted = json.loads(path.read_bytes())
    assert persisted == {
        "version": 1,
        "server": server,
        "context": "default",
        "app_id": APP_ID,
        "action": "stop",
        "expected_revision": 1,
        "request_id": first["request_id"],
        "request_created_at": "2026-11-30T10:05:00Z",
    }
    assert transport.app_reads == 1

    mode["fail"] = False
    clock.advance(2)
    code, out, err = _run_cli(
        config_dir, transport, ["--json", "stop", "--app", APP_ID], clock
    )
    assert code == 0
    body = json.loads(out)
    assert body["ok"] is True
    assert body["operation_id"] == 43
    assert len(transport.action_requests) == 5
    replay = transport.action_requests[-1]["payload"]
    assert replay == first
    assert replay["request_created_at"] == "2026-11-30T10:05:00Z"
    assert not path.exists()
    assert transport.app_reads == 1

    # A retained uncertain intent refuses a different explicit revision.
    mode["fail"] = True
    transport.action_requests.clear()
    code, out, err = _run_cli(
        config_dir, transport, ["--json", "stop", "--app", APP_ID], clock
    )
    assert code == 1
    assert len(transport.action_requests) == 4
    persisted_bytes = path.read_bytes()
    persisted = json.loads(persisted_bytes)
    clock.advance(5)
    before_calls = len(transport.action_requests)
    code, out, err = _run_cli(
        config_dir,
        transport,
        ["--json", "stop", "--app", APP_ID, "--expected-revision", "2"],
        clock,
    )
    assert code == 1
    body = json.loads(out)
    assert body["ok"] is False
    assert "pending stop" in body["error"]["message"]
    assert "expected_revision" in body["error"]["message"] or (
        "revision 1" in body["error"]["message"]
    )
    assert "--expected-revision 1" in body["error"]["message"]
    assert len(transport.action_requests) == before_calls
    assert path.read_bytes() == persisted_bytes
    assert transport.app_reads == 2

    mode["fail"] = False
    code, out, err = _run_cli(
        config_dir,
        transport,
        ["--json", "stop", "--app", APP_ID, "--expected-revision", "1"],
        clock,
    )
    assert code == 0
    assert len(transport.action_requests) == before_calls + 1
    replay_payload = transport.action_requests[-1]["payload"]
    assert replay_payload["expected_revision"] == persisted["expected_revision"]
    assert replay_payload["request_id"] == persisted["request_id"]
    assert replay_payload["request_created_at"] == persisted["request_created_at"]
    assert replay_payload["request_created_at"] == "2026-11-30T10:05:02Z"
    assert not path.exists()


def test_action_timeout_after_acceptance_does_not_resubmit_or_keep_intent(
    cli_sample, tmp_path, monkeypatch,
):
    config_dir = _config_dir(cli_sample, tmp_path)
    clock = Clock()
    transport = LifecycleTransport()
    transport.action_handler = lambda *_: _operation(45)
    transport.operation = {
        "id": 45,
        "app_id": APP_ID,
        "kind": "stop",
        "state": "running",
        "poll_after_ms": 100,
        "created_at": "2026-11-30T10:05:00Z",
    }
    transport.operation_handler = lambda api, op_id: _json_response(
        dict(transport.operation)
    )
    monotonic = {"now": 0.0}

    def sleep(delay):
        monotonic["now"] += delay

    monkeypatch.setattr(deploy.time, "monotonic", lambda: monotonic["now"])
    monkeypatch.setattr(deploy.time, "sleep", sleep)
    code, out, err = _run_cli(
        config_dir,
        transport,
        [
            "--json",
            "stop",
            "--app",
            APP_ID,
            "--wait",
            "--timeout",
            "1s",
        ],
        clock,
    )
    assert code == 7
    body = json.loads(out)
    assert body["ok"] is False
    assert body["operation_id"] == 45
    assert body["operation_state"] == "running"
    assert body["wait_timed_out"] is True
    assert body["unverified"] is True
    assert body["error"]["code"] == "wait_timeout"
    assert len(transport.action_requests) == 1
    assert transport.operation_reads >= 2
    assert not _action_path(config_dir, cli_sample).exists()


def test_action_final_read_failure_is_unverified_without_resubmission(
    cli_sample, tmp_path, monkeypatch,
):
    config_dir = _config_dir(cli_sample, tmp_path)
    clock = Clock()
    transport = LifecycleTransport()
    transport.action_handler = lambda *_: _operation(46)
    transport.operation = {
        "id": 46,
        "app_id": APP_ID,
        "kind": "stop",
        "state": "completed",
        "created_at": "2026-11-30T10:05:00Z",
    }

    def app_handler(api, app):
        if api.app_reads > 1:
            raise TransportError("connection reset on final read")
        return _json_response(app)

    transport.app_handler = app_handler
    code, out, err = _run_cli(
        config_dir,
        transport,
        ["--json", "stop", "--app", APP_ID, "--wait", "--timeout", "5s"],
        clock,
    )
    assert code == 1
    body = json.loads(out)
    assert body["ok"] is False
    assert body["operation_id"] == 46
    assert body["operation_state"] == "completed"
    assert body["unverified"] is True
    assert body["error"]["code"] == "transport_error"
    assert len(transport.action_requests) == 1
    assert not _action_path(config_dir, cli_sample).exists()


def test_restore_accepted_response_lost_replays_once_without_second_revision(
    cli_sample, tmp_path, monkeypatch,
):
    _no_sleep(monkeypatch)
    config_dir = _config_dir(cli_sample, tmp_path)
    clock = Clock()
    transport = LifecycleTransport(app=_app_payload(source_version=5))
    accepted = set()

    def restore_handler(api, item):
        payload = item["payload"]
        request_id = payload["request_id"]
        if request_id not in accepted:
            accepted.add(request_id)
            transport.app["source_version"] = 6
            transport.app["active_version"] = 6
            raise TransportError("connection reset after restore was accepted")
        return _json_response(
            {
                "submission_id": "sub_restore",
                "app_id": APP_ID,
                "version": 6,
                "replayed": True,
                "source_outcome": "accepted",
                "deployment_requested": True,
                "deployment_operation_id": 51,
            },
            status=202,
        )

    transport.restore_handler = restore_handler
    transport.operation = {
        "id": 51,
        "app_id": APP_ID,
        "kind": "deploy",
        "state": "completed",
        "source_version": 6,
        "created_at": "2026-11-30T10:05:00Z",
    }
    code, out, err = _run_cli(
        config_dir, transport, ["--json", "restore", APP_ID, "--version", "2"], clock
    )
    assert code == 0
    body = json.loads(out)
    assert body["ok"] is True
    assert body["version"] == 6
    assert body["restored_from_version"] == 2
    assert body["check"]["verified"] is True
    assert len(transport.restore_requests) == 2
    assert transport.restore_requests[0]["payload"] == transport.restore_requests[
        1
    ]["payload"]
    assert transport.restore_requests[0]["payload"]["base_version"] == 5
    assert len(accepted) == 1
    assert transport.app["source_version"] == 6
    assert not _action_path(config_dir, cli_sample, action="restore").exists()


def test_action_contexts_on_one_server_keep_separate_intents(
    cli_sample, tmp_path, monkeypatch,
):
    _no_sleep(monkeypatch)
    config_dir = _config_dir(cli_sample, tmp_path)
    config = auth.load_config(config_dir)
    other = auth.Context.from_mapping(config.contexts["default"].to_mapping())
    other.name = "other"
    config.put(other)
    auth.save_config(config_dir, config)
    tokens = auth.load_tokens(auth.token_path(config_dir, "default"))
    auth.save_tokens(auth.token_path(config_dir, "other"), tokens)

    clock = Clock()
    transport = LifecycleTransport()
    mode = {"fail": True}

    def action_handler(api, item):
        if mode["fail"]:
            raise TransportError("connection reset while sending stop")
        return _operation(61, item["action"])

    transport.action_handler = action_handler
    default_path = _action_path(
        config_dir, cli_sample, context="default"
    )
    other_path = _action_path(config_dir, cli_sample, context="other")
    code, out, err = _run_cli(
        config_dir, transport, ["--json", "stop", "--app", APP_ID], clock
    )
    assert code == 1
    assert default_path.exists()
    default_intent = json.loads(default_path.read_bytes())
    assert default_intent["context"] == "default"
    assert transport.app_reads == 1

    mode["fail"] = False
    clock.advance(1)
    code, out, err = _run_cli(
        config_dir,
        transport,
        ["--context", "other", "--json", "stop", "--app", APP_ID],
        clock,
    )
    assert code == 0
    body = json.loads(out)
    assert body["ok"] is True
    assert body["operation_id"] == 61
    assert len(transport.action_requests) == 5
    other_payload = transport.action_requests[-1]["payload"]
    assert other_payload["request_id"] != default_intent["request_id"]
    assert other_payload["request_created_at"] == "2026-11-30T10:05:01Z"
    assert not other_path.exists()
    assert default_path.exists()
    assert json.loads(default_path.read_bytes()) == default_intent
    assert transport.app_reads == 2


def test_missing_delete_confirmation_changes_no_action_state(
    cli_sample, tmp_path,
):
    config_dir = _config_dir(cli_sample, tmp_path)
    before = {
        path.relative_to(config_dir): path.read_bytes()
        for path in (config_dir / "actions").glob("*.json")
    }
    transport = LifecycleTransport()
    code, out, err = _run_cli(
        config_dir, transport, ["--json", "delete", "--app", APP_ID], Clock()
    )
    assert code == 2
    body = json.loads(out)
    assert body["ok"] is False
    assert body["error"]["code"] == "usage"
    after = {
        path.relative_to(config_dir): path.read_bytes()
        for path in (config_dir / "actions").glob("*.json")
    }
    assert after == before
    assert transport.action_requests == []
    assert transport.app_reads == 0


def test_delayed_action_response_does_not_remove_a_newer_intent(tmp_path):
    store = deploy.ActionStore(tmp_path / "config")
    server = "https://easley.example.test"
    old = deploy.ActionIntent(
        server=server,
        context="default",
        app_id=APP_ID,
        action="stop",
        expected_revision=1,
        request_id="cli_stop_old",
        request_created_at=CLOCK_START,
    )
    store.save(old)
    loaded = store.load(server, "default", APP_ID, "stop")
    assert loaded is not None
    # Replay must keep fractional digits beyond datetime's microsecond precision.
    precise = {**loaded.to_mapping(), "request_created_at": "2026-11-30T10:05:00.123456789Z"}
    assert deploy.ActionIntent.from_mapping(precise).to_mapping() == precise
    newer = deploy.ActionIntent(
        server=server,
        context="default",
        app_id=APP_ID,
        action="stop",
        expected_revision=2,
        request_id="cli_stop_new",
        request_created_at=CLOCK_START + timedelta(seconds=5),
    )
    store.save(newer)
    path = store.path(server, "default", APP_ID, "stop")
    newer_bytes = path.read_bytes()
    assert store.remove(loaded) is False
    assert path.read_bytes() == newer_bytes
    assert store.load(server, "default", APP_ID, "stop").request_id == "cli_stop_new"
    assert store.remove(newer) is True
    assert not path.exists()


def _save_absent_worker(
    directory, server, request_id, barrier, queue
):
    candidate = deploy.ActionIntent(
        server=server,
        context="default",
        app_id=APP_ID,
        action="stop",
        expected_revision=1,
        request_id=request_id,
        request_created_at=CLOCK_START,
    )
    store = deploy.ActionStore(Path(directory))
    barrier.wait(timeout=10)
    intent, created = store.save_if_absent(candidate)
    queue.put((request_id, intent.request_id, created))


def test_two_processes_racing_to_create_action_intent_share_one_identity(
    tmp_path,
):
    config_dir = tmp_path / "config"
    server = "https://easley.example.test"
    context = multiprocessing.get_context("fork")
    barrier = context.Barrier(2)
    queue = context.Queue()
    processes = [
        context.Process(
            target=_save_absent_worker,
            args=(
                str(config_dir),
                server,
                f"cli_stop_race_{index}",
                barrier,
                queue,
            ),
        )
        for index in range(2)
    ]
    for process in processes:
        process.start()
    results = [queue.get(timeout=15) for _ in processes]
    for process in processes:
        process.join(timeout=15)
        assert process.exitcode == 0
    assert sorted(result[0] for result in results) == [
        "cli_stop_race_0",
        "cli_stop_race_1",
    ]
    returned_ids = {result[1] for result in results}
    assert len(returned_ids) == 1
    created_flags = [result[2] for result in results]
    assert sorted(created_flags) == [False, True]
    store = deploy.ActionStore(config_dir)
    path = store.path(server, "default", APP_ID, "stop")
    persisted = store.load(server, "default", APP_ID, "stop")
    assert persisted is not None
    assert persisted.request_id == next(iter(returned_ids))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


class ConcurrentActionTransport:
    def __init__(self):
        self.lock = threading.Lock()
        self.barrier = threading.Barrier(2)
        self.action_requests = []
        self.app_reads = 0

    def __call__(self, method, url, headers, body, timeout):
        path = urlsplit(url).path
        if method == "GET" and path == f"/api/v1/apps/{APP_ID}":
            with self.lock:
                self.app_reads += 1
            self.barrier.wait(timeout=10)
            return _json_response(_app_payload())
        if method == "POST" and path == f"/api/v1/apps/{APP_ID}/stop":
            payload = json.loads(body)
            with self.lock:
                self.action_requests.append(payload)
            return _operation(71, "stop")
        raise AssertionError(f"unexpected request {method} {url}")


def test_concurrent_action_invocations_send_one_identity(
    cli_sample, tmp_path,
):
    config_dir = _config_dir(cli_sample, tmp_path)
    transport = ConcurrentActionTransport()
    results = [None, None]

    def invoke(index):
        out = io.StringIO()
        err = io.StringIO()
        code = commands.main(
            ["--json", "stop", "--app", APP_ID],
            stdout=out,
            stderr=err,
            stdin=NoRead(),
            config_dir=config_dir,
            transport=transport,
            now=Clock(),
        )
        results[index] = (code, out.getvalue(), err.getvalue())

    threads = [
        threading.Thread(target=invoke, args=(index,)) for index in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
        assert not thread.is_alive()
    for result in results:
        assert result is not None
        code, out, err = result
        assert code == 0, (out, err)
        assert json.loads(out)["operation_id"] == 71
    assert len(transport.action_requests) == 2
    first, second = transport.action_requests
    assert first == second
    assert first["request_id"].startswith("cli_stop_")
    assert first["expected_revision"] == 1
    assert first["request_created_at"] == "2026-11-30T10:05:00Z"
    assert transport.app_reads == 2
    assert not _action_path(config_dir, cli_sample).exists()
