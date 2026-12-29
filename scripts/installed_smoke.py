"""Smoke-test the installed Easley Core and CLI packages in one fresh venv.

Run with the fresh environment's Python using ``-I`` and a working directory
outside the checkout. All imports and commands come from the installed wheels.
"""

from __future__ import annotations

import asyncio
import json
import os
import pty
import select
import signal
import subprocess
import sys
import time
from pathlib import Path


def _env(venv: Path, work: Path) -> dict[str, str]:
    return {
        "PATH": f"{venv / 'bin'}{os.pathsep}{os.defpath}",
        "HOME": str(work / "home"),
        "XDG_CONFIG_HOME": str(work / "config"),
        "EASLEY_CLI_CONFIG_DIR": str(work / "cli-config"),
        "PYTHONNOUSERSITE": "1",
    }


def _command(command: list[str], *, work: Path, env: dict[str, str], expect: int = 0):
    completed = subprocess.run(
        command,
        cwd=work,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != expect:
        raise RuntimeError(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            f"{(completed.stderr or completed.stdout)[-800:]}"
        )
    return completed


def _bootstrap(venv: Path, work: Path, env: dict[str, str]) -> None:
    config = work / "server.env"
    config.write_text(
        "\n".join(
            [
                "EASLEY_ENV=dev",
                "BASE_URL=http://localhost:8080",
                "ADMIN_EMAILS=admin@example.com",
                "PUBLIC_SIGNUP_ENABLED=false",
                f"DB_PATH={work / 'core.db'}",
                f"SOURCES_DIR={work / 'sources'}",
                f"DATA_DIR={work / 'data'}",
                f"SUBMISSIONS_DIR={work / 'submissions'}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    command = [
        str(venv / "bin/easley"),
        "admin",
        "set-password",
        "--email",
        "admin@example.com",
        "--env",
        str(config),
    ]
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(work)
            os.execve(command[0], command, env)
        except OSError:
            os._exit(127)
    prompts = (b"password:", b"confirm password:")
    sent = 0
    output = b""
    deadline = time.monotonic() + 30
    try:
        while time.monotonic() < deadline:
            finished, status = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                code = os.waitstatus_to_exitcode(status)
                if code != 0 or not (work / "core.db").is_file():
                    raise RuntimeError("disposable administrator bootstrap failed")
                return
            readable, _, _ = select.select([fd], [], [], 0.1)
            if not readable:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                time.sleep(0.05)
                continue
            if not chunk:
                continue
            output += chunk
            if sent < len(prompts) and prompts[sent] in output.lower():
                os.write(fd, b"installed-check-password\n")
                sent += 1
                output = b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass
    raise RuntimeError("disposable administrator bootstrap timed out")


def _healthz(work: Path) -> None:
    import httpx

    from easley_core.config import load_config
    from easley_core.server import create_app

    base = work / "health"
    config = load_config(
        None,
        {
            "EASLEY_ENV": "dev",
            "BASE_URL": "http://localhost:8080",
            "PUBLIC_SIGNUP_ENABLED": "false",
            "DB_PATH": str(base / "health.db"),
            "SOURCES_DIR": str(base / "sources"),
            "DATA_DIR": str(base / "data"),
            "SUBMISSIONS_DIR": str(base / "submissions"),
        },
    )

    async def request() -> None:
        app = create_app(config)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://localhost:8080",
            ) as client:
                response = await client.get("/healthz")
                if response.status_code != 200 or response.text != "ok\n":
                    raise RuntimeError(
                        f"in-process /healthz returned {response.status_code}"
                    )

    asyncio.run(request())


def _starter_smoke() -> None:
    from easley_core import starters

    path = "customers/customers.js"
    release = starters.customers_files(starters.CustomersVersion)
    files = starters.files_for("customers")
    if files.get(f"cmd/app/static/{path}") != release[path]:
        raise RuntimeError(f"Customers starter is missing the installed block asset {path}")


def _cli_smoke(venv: Path, work: Path, env: dict[str, str]) -> None:
    project = work / "cli-project"
    project.mkdir()
    (project / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    (project / "README.md").write_text("smoke\n", encoding="utf-8")
    result = _command(
        [
            str(venv / "bin/easley-cli"),
            "--json",
            "--no-input",
            "deploy",
            "--app",
            "app_0123456789abcdef0123456789abcdef",
            "--root",
            str(project),
            "--dry-run",
        ],
        work=work,
        env=env,
    )
    inventory = json.loads(result.stdout)
    if not inventory.get("ok") or inventory.get("file_count", 0) < 2:
        raise RuntimeError("CLI offline dry run did not report the local inventory")
    missing = work / "missing-project"
    missing.mkdir()
    failed = _command(
        [
            str(venv / "bin/easley-cli"),
            "--json",
            "--no-input",
            "deploy",
            "--app",
            "app_0123456789abcdef0123456789abcdef",
            "--root",
            str(missing),
            "--dry-run",
        ],
        work=work,
        env=env,
        expect=4,
    )
    if json.loads(failed.stdout).get("ok") is not False:
        raise RuntimeError("CLI missing-Dockerfile JSON error was not reported")


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 2:
        print("usage: installed_smoke.py WORK_DIR VENV", file=sys.stderr)
        return 2
    work = Path(arguments[0]).resolve()
    venv = Path(arguments[1]).resolve()
    modules = ("easley_core", "easley_cli")
    for name in modules:
        module = __import__(name)
        location = Path(module.__file__).resolve()
        if not location.is_relative_to(venv):
            raise RuntimeError(f"{name} imported outside the fresh environment: {location}")
    env = _env(venv, work)
    (work / "home").mkdir(exist_ok=True)
    for binary, expected_help in (
        (venv / "bin/easley", "usage: easley"),
        (venv / "bin/easley-cli", "Usage:"),
    ):
        help_output = _command([str(binary), "--help"], work=work, env=env).stdout
        if expected_help not in help_output:
            raise RuntimeError(f"{binary.name} help output was unexpected")
    _bootstrap(venv, work, env)
    _healthz(work)
    _starter_smoke()
    _cli_smoke(venv, work, env)
    print(
        "installed_smoke: imports, entry-point help, admin bootstrap, /healthz, "
        "Customers starter assets and CLI dry runs passed from installed wheels"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"installed_smoke: {exc}", file=sys.stderr)
        raise SystemExit(1)
