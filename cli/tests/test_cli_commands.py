"""Offline command surface, dry-run inventories, JSON envelopes and durations."""

import io
import json
import os
import shutil
from datetime import UTC, datetime
from urllib.parse import urlsplit

import pytest

from easley_cli import commands
from easley_cli.transport import Response

FIXED_NOW = datetime(2026, 11, 30, 10, 10, tzinfo=UTC)


class NoRead(io.StringIO):
    def read(self, *args, **kwargs):
        raise AssertionError("the command must not prompt for input")


class NoRequests:
    def __init__(self):
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        raise AssertionError("the command must not make a request")


def _run(args, config_dir, *, transport=None, now=None, stdin=None, home=None):
    out = io.StringIO()
    err = io.StringIO()
    code = commands.main(
        args,
        stdout=out,
        stderr=err,
        stdin=stdin or NoRead(),
        config_dir=config_dir,
        transport=transport or NoRequests(),
        now=now or (lambda: FIXED_NOW),
    )
    return code, out.getvalue(), err.getvalue()


def _project(root, files, ignore=""):
    root.mkdir(parents=True, exist_ok=True)
    for path, content in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    if ignore:
        (root / ".easleyignore").write_text(ignore)
    return root


def _json_single(text):
    value = json.loads(text)
    assert isinstance(value, dict)
    return value


def _capabilities(limits):
    return {
        "api_version": "v1",
        "audience": "https://easley.example.test/api",
        "scopes": ["apps:read", "apps:manage"],
        "source": {"dockerfile": "Dockerfile", "required": True},
        "limits": limits,
    }


class CapabilitiesTransport:
    def __init__(self, limits):
        self.capabilities = _capabilities(limits)
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url))
        if method == "GET" and url.endswith("/api/v1/capabilities"):
            return Response(
                status=200,
                headers={"Content-Type": "application/json"},
                body=json.dumps(self.capabilities).encode(),
            )
        raise AssertionError(f"unexpected request {method} {url}")


def test_invalid_usage_returns_two_without_dispatch(tmp_path):
    config_dir = tmp_path / "missing-config"
    transport = NoRequests()
    bad_commands = [
        ["deploy"],
        ["deploy", "--app", "app_x", "--new", "name"],
        ["deploy", "--bogus"],
        ["delete", "--app", "app_x"],
        ["cancel", "--submission", "sub_x"],
        ["status", "--app", "app_x", "--expect-version", "0"],
        ["operations", "--app", "app_x", "--limit", "0"],
        ["history"],
        ["context", "unknown"],
        ["version", "--bogus"],
    ]
    for args in bad_commands:
        code, out, err = _run(args, config_dir, transport=transport)
        assert code == 2, (args, code, out, err)
        assert "easley-cli:" in err
        assert not config_dir.exists()
        assert out == ""
    for args in (["--json", "--context"], ["--json", "unknown-command"]):
        code, out, err = _run(args, config_dir, transport=transport)
        assert code == 2
        body = _json_single(out)
        assert body["ok"] is False
        assert body["error"]["code"] in {"usage", "invalid_request"}
    assert transport.calls == 0
    assert not config_dir.exists()


def test_dry_run_invalid_inventory_sources_map_to_validation_or_limit(tmp_path, cli_sample):
    root = _project(tmp_path / "project", {"Dockerfile": "FROM scratch\n"})
    os.symlink(root / "Dockerfile", root / "linked")
    config_dir = tmp_path / "missing-config"
    code, out, err = _run(
        ["--json", "deploy", "--dry-run", "--root", str(root)],
        config_dir,
    )
    assert code == 4
    body = _json_single(out)
    assert body["ok"] is False
    assert body["error"]["code"] == "unsafe_path"
    assert not body["inventory_complete"]
    assert body["files"] == [] and body["inventory_digest"] == ""
    assert not config_dir.exists()

    missing_root = tmp_path / "not-a-directory"
    code, out, err = _run(
        ["--json", "deploy", "--dry-run", "--root", str(missing_root)],
        tmp_path / "missing-config-2",
    )
    assert code == 4
    body = _json_single(out)
    assert body["ok"] is False
    assert body["error"]["code"] == "validation_failed"
    assert not body["inventory_complete"]

    limited_root = _project(
        tmp_path / "limited-project",
        {"Dockerfile": "FROM scratch\n", "one.txt": "1\n", "two.txt": "2\n"},
    )
    fixture_config = tmp_path / "config"
    shutil.copytree(cli_sample / "config", fixture_config)
    transport = CapabilitiesTransport(
        {
            "max_upload_chunk_bytes": 16384,
            "max_files": 1,
            "max_file_bytes": 1024,
            "max_total_bytes": 4096,
        }
    )
    code, out, err = _run(
        ["--json", "deploy", "--dry-run", "--root", str(limited_root)],
        fixture_config,
        transport=transport,
    )
    assert code == 6
    body = _json_single(out)
    assert body["ok"] is False
    assert body["error"]["code"] == "limit"
    assert "at most 1" in body["error"]["message"]
    assert len(body["files"]) == 3
    assert len(transport.calls) == 1


class StatusErrorTransport:
    def __call__(self, method, url, headers, body, timeout):
        if method == "GET" and urlsplit(url).path.endswith(
            "/apps/app_00000000000000000000000000000001"
        ):
            return Response(
                status=404,
                headers={"Content-Type": "application/json"},
                body=json.dumps(
                    {
                        "error": {
                            "code": "app_not_found",
                            "message": "That app was not found.",
                            "retryable": False,
                            "request_id": "req_test",
                        }
                    }
                ).encode(),
            )
        raise AssertionError(f"unexpected request {method} {url}")


def test_json_api_failure_and_redaction_produce_one_object(tmp_path, cli_sample):
    config_dir = tmp_path / "config"
    shutil.copytree(cli_sample / "config", config_dir)
    code, out, err = _run(
        [
            "--json",
            "status",
            "--app",
            "app_00000000000000000000000000000001",
        ],
        config_dir,
        transport=StatusErrorTransport(),
    )
    assert code == 8
    body = _json_single(out)
    assert body["ok"] is False
    assert body["error"]["code"] == "app_not_found"
    assert body["error"]["request_id"] == "req_test"
    assert err == ""

    class LeakyTransport:
        def __call__(self, method, url, headers, body, timeout):
            return Response(
                status=409,
                headers={"Content-Type": "application/json"},
                body=json.dumps(
                    {
                        "error": {
                            "code": "version_conflict",
                            "message": (
                                "Dokku provider detail token=secret123"
                                 " Authorization: Bearer another-secret"
                                 ' {"access_token": "quoted-sentinel"}'
                                 " Authorization: Basic basic-sentinel"
                                 " https://user:url-sentinel@example.test/"
                                 ' password="a spaced-sentinel password"'
                            ),
                            "retryable": False,
                            "request_id": "req_conflict",
                        }
                    }
                ).encode(),
            )

    code, out, err = _run(
        [
            "--json",
            "status",
            "--app",
            "app_00000000000000000000000000000001",
        ],
        config_dir,
        transport=LeakyTransport(),
    )
    assert code == 5
    body = _json_single(out)
    message = body["error"]["message"]
    assert "secret123" not in message
    assert "another-secret" not in message
    assert "quoted-sentinel" not in message
    assert "basic-sentinel" not in message
    assert "url-sentinel" not in message
    assert "spaced-sentinel" not in message
    assert "Dokku" not in message
    assert "[redacted]" in message
    assert "[hosting detail]" in message
    assert err == ""


def test_duration_options_reject_zero_before_dispatch(tmp_path):
    config_dir = tmp_path / "missing-config"
    transport = NoRequests()
    code, out, err = _run(
        ["deploy", "--dry-run", "--root", ".", "--timeout", "0s"], config_dir, transport=transport
    )
    assert code == 2, (out, err)
    assert "invalid --timeout" in err
    assert out == ""
    assert transport.calls == 0
    assert not config_dir.exists()


def test_parse_timeout_preserves_omitted_default_and_rejects_nonpositive():
    assert commands.parse_timeout(None, "5m") == 300.0
    assert commands.parse_timeout("1ms", "5m") == 0.001
    for value in ("0s", "0ms", "0h", "0", "", "-1s", "-1m", "invalid"):
        with pytest.raises(commands.UsageError):
            commands.parse_timeout(value, "5m")
