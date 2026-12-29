#!/usr/bin/env python3
"""Install the remote CLI wheel in isolation and check a live Easley installation."""

import argparse
import base64
import getpass
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from uuid import uuid4

APP_ID = re.compile(r"app_[0-9a-f]{32}")
HEALTH_BODY = b"easley-cli smoke test\n"
DOCKERFILE = """FROM python:3.15.2-slim
WORKDIR /app
COPY healthz .
USER 65532:65532
CMD ["python", "-m", "http.server", "5000", "--bind", "0.0.0.0"]
"""


class SmokeFailure(Exception):
    """One acceptance check failed."""


def require(condition, message):
    if not condition:
        raise SmokeFailure(message)


def call_cli(binary, work, env, *args, stdin=None, exit_code=0, timeout=60):
    """Run the installed CLI and return its JSON without exposing raw output."""
    result = subprocess.run(
        [binary, "--json", "--no-input", *args],
        cwd=work, env=env, input=stdin or "", capture_output=True, text=True, timeout=timeout,
    )
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        raise SmokeFailure(f"{args[0]} exited {result.returncode} without valid JSON") from None
    require(isinstance(payload, dict), f"{args[0]} did not return a JSON object")
    if result.returncode != exit_code:
        code = payload.get("error", {}).get("code", "")
        suffix = f" ({code})" if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,64}", code) else ""
        raise SmokeFailure(f"{args[0]} exited {result.returncode}{suffix}; expected {exit_code}")
    require(payload.get("ok") is (exit_code == 0), f"{args[0]} returned inconsistent status")
    return payload


def check_version(cli, app_id, version):
    check = cli("status", "--app", app_id, "--expect-version", str(version))["check"]
    require(
        check["fresh"] and check["verified"] and check["availability"] == "running"
        and check["active_version"] == version,
        "status did not verify the expected serving version",
    )
    print(f"Fresh serving check passed for v{version}.", flush=True)


def check_operations(cli, app_id, expected_id=None):
    page = cli("operations", "--app", app_id, "--limit", "1")
    operations = page["operations"]
    require(len(operations) == 1, "operation history did not return its newest record")
    operation_id = operations[0]["id"]
    require(expected_id is None or operation_id == expected_id, "newest operation ID changed")
    exact = cli("inspect", "--app", app_id, "--operation", str(operation_id))
    require(exact["operation"]["id"] == operation_id, "inspection returned a different operation")
    if cursor := page.get("next_before_operation_id"):
        older = cli("operations", "--app", app_id, "--before-operation-id", str(cursor), "--limit", "1")
        require(
            cursor == operation_id and len(older["operations"]) == 1
            and older["operations"][0]["id"] < operation_id,
            "operation history did not advance to an older record",
        )
    print(f"Operation history and exact inspection passed for operation {operation_id}.", flush=True)


def check_http(cli, app_id, path, version, *, check_body=False):
    response = cli("request", "--app", app_id, "--path", path, "--timeout", "15s")["response"]
    require(response["status"] == 200 and not response["timed_out"], f"GET {path} did not return HTTP 200")
    evidence = response["evidence"]
    require(
        not evidence.get("read_failed")
        and evidence["active_version_before"] == evidence["active_version_after"] == version,
        "HTTP response could not be attributed to the checked version",
    )
    if check_body:
        body = response["body"]
        content = base64.b64decode(body) if response["encoding"] == "base64" else body.encode()
        require(content == HEALTH_BODY and not response["truncated"], "health response body did not match")
    print(f"Bounded GET {path} returned HTTP 200.", flush=True)


def check_disposable_deploy(cli, project):
    """Verify timeout and resume against the operation from a new private app."""
    name = f"cli-smoke-{uuid4().hex[:12]}"
    print(f"Creating private smoke app {name}.", flush=True)
    app = cli("create", "--name", name)["app"]
    app_id = app["app_id"]
    require(APP_ID.fullmatch(app_id) and app["name"] == name, "create did not identify the smoke app")
    print(f"Created disposable app {app_id}.", flush=True)
    try:
        require(app["public"] is False and app["source_version"] == 0, "expected a private empty app")
        timed_out = cli(
            "deploy", "--app", app_id, "--root", project, "--wait", "--timeout", "1s", exit_code=7,
        )
        operation_id = timed_out.get("operation_id", 0)
        version = timed_out.get("accepted_version")
        require(
            timed_out.get("wait_timed_out") and timed_out["app_id"] == app_id
            and version == 1 and operation_id > 0,
            "wait ended without a durable app, operation and accepted version",
        )
        print(f"Wait timed out after accepting v{version}; resuming operation {operation_id}.", flush=True)
        resumed = cli("resume", "--root", project, "--wait", "--timeout", "8m", timeout=520)
        require(
            resumed["app_id"] == app_id and resumed["operation_id"] == operation_id
            and resumed["accepted_version"] == version and resumed["operation_state"] == "completed",
            "resume did not complete the original deployment",
        )
        check_version(cli, app_id, version)
        check_operations(cli, app_id, operation_id)
        check_http(cli, app_id, "/healthz", version, check_body=True)
    finally:
        print(f"Deleting disposable app {app_id}.", flush=True)
        deleted = cli("delete", "--app", app_id, "--yes", "--wait", "--timeout", "2m", timeout=145)
        require(deleted.get("operation_state") == "completed", f"cleanup of {app_id} needs verification")
        print(f"Deletion completed for {app_id}.", flush=True)


def run(options, work):
    env = os.environ.copy()
    for key in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"):
        env.pop(key, None)
    env["EASLEY_CLI_CONFIG_DIR"] = str(work / "config")
    venv = work / "venv"
    for command in (
        ["uv", "--offline", "venv", "--python", "3.15.2", str(venv)],
        ["uv", "--offline", "pip", "install", "--python", str(venv / "bin/python"),
         "--no-index", "--no-deps", str(options.wheel)],
    ):
        subprocess.run(command, cwd=work, env=env, check=True, timeout=60)
    binary = venv / "bin/easley-cli"
    subprocess.run([binary, "version"], cwd=work, env=env, check=True, timeout=10)
    cli = partial(call_cli, binary, work, env)
    code = getpass.getpass("MCP API handoff code: ") if sys.stdin.isatty() else sys.stdin.read(4097)
    require(0 < len(code.strip()) <= 4096 and len(code) <= 4097, "a fresh handoff code is required")
    login = cli("login", "--server", options.server, "--handoff-stdin", stdin=code.strip())
    scopes = set(login["scopes"])
    require(
        "apps:use" in scopes and bool(scopes & {"apps:read", "apps:manage"}),
        "request apps:use and apps:read (or apps:manage) when issuing the handoff",
    )
    print("MCP handoff login passed.", flush=True)

    capabilities = cli("capabilities")["capabilities"]
    features = capabilities.get("features", {})
    require(
        capabilities["api_version"] == "v1" and capabilities["audience"] == login["audience"]
        and features.get("operation_history") is True and features.get("staged_file_reads") is True,
        "installation did not advertise the expected API capabilities",
    )
    project = work / "project"
    project.mkdir()
    (project / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
    (project / "healthz").write_bytes(HEALTH_BODY)
    inventory = cli("deploy", "--root", project, "--dry-run")
    require(inventory["file_count"] == 2, "source dry run did not identify the two project files")
    print("Capabilities and Dockerfile inventory passed.", flush=True)

    listing = cli("apps")["result"]
    quota = listing["workspace"]["app_quota"]
    print(f"Workspace app quota: {quota['used']} of {quota['limit']} used.", flush=True)
    read_app = options.read_app or next(
        (app["app_id"] for app in listing["apps"] if app["availability"] == "running"), None,
    )
    if read_app:
        observed = cli("status", "--app", read_app)["check"]
        version = observed["serving_version"]
        require(observed["fresh"] and version and version > 0, "read-check app has no verified release")
        check_version(cli, read_app, version)
        mismatch = cli("status", "--app", read_app, "--expect-version", str(version + 1), exit_code=5)
        require(mismatch["check"]["reason"] == "version_mismatch", "incorrect expected version was not rejected")
        print("Incorrect expected version returned exit 5.", flush=True)
        check_operations(cli, read_app)
        check_http(cli, read_app, options.read_path, version)
    if not options.deploy:
        return 0
    if quota["remaining"] < 1:
        print("Deploy and resume skipped: workspace has no free app slots.", flush=True)
        return 6
    require("apps:manage" in scopes, "deploy checks require apps:manage")
    expires_at = datetime.fromisoformat(login["expires_at"])
    require(expires_at - datetime.now(UTC) >= timedelta(minutes=11), "use a handoff with at least 11 minutes left")
    check_disposable_deploy(cli, project)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", required=True, type=Path, help="path to a built easley-cli wheel")
    parser.add_argument("--server", required=True, help="Easley control origin")
    parser.add_argument("--read-app", help="running app ID for read-only checks (defaults to the first running app)")
    parser.add_argument("--read-path", default="/", help="path returning HTTP 200 in the read-check app")
    parser.add_argument("--deploy", action="store_true", help="create, deploy, resume and delete a private smoke app")
    options = parser.parse_args()
    options.wheel = options.wheel.resolve()
    try:
        require(options.wheel.is_file() and options.wheel.suffix == ".whl", "provide a built wheel")
        with tempfile.TemporaryDirectory(prefix="easley-cli-smoke-") as directory:
            return run(options, Path(directory))
    except (SmokeFailure, subprocess.SubprocessError, OSError, ValueError, KeyError) as error:
        print(f"Smoke check failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
