"""Operator alerts, reset and host diagnostics."""

import json
import sqlite3
import stat
import subprocess
import time
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from easley_core import operator
from easley_core.config import ConfigError, load_config
from easley_core.maintenance import installation_lock
from easley_core.maintenance.signup_alerts import (
    CHECKPOINT_FILE,
    SignupAlert,
    SignupAlertError,
    check_signup_alerts,
    parse_telegram_credentials,
)
from easley_core.store.database import Database
from easley_core.store.readonly import APPLICATION_ID
from test_backup import _held_installation_lock


def test_operator_alert_checkpoint_resumes_after_delivery_failure(tmp_path):
    alerts_db = tmp_path / "alerts.db"
    with sqlite3.connect(alerts_db) as connection:
        connection.executescript(
            f"""
            PRAGMA application_id = {APPLICATION_ID};
            PRAGMA user_version = 1;
            CREATE TABLE workspaces (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE signup_setups (
                completed_at TEXT, completed_workspace_id INTEGER
            );
            INSERT INTO workspaces VALUES (1, 'Earlier workspace');
            INSERT INTO signup_setups VALUES ('2026-12-01T00:00:00Z', 1);
            """
        )

    state = tmp_path / "alerts-state"
    delivered = []
    check_signup_alerts(alerts_db, state, delivered.append, spacing=0)
    checkpoint = state / CHECKPOINT_FILE
    assert delivered == []
    assert checkpoint.read_text() == "1\n"
    assert stat.S_IMODE(checkpoint.stat().st_mode) == 0o600

    with sqlite3.connect(alerts_db) as connection:
        connection.executescript(
            """
            INSERT INTO workspaces VALUES (2, 'Second workspace');
            INSERT INTO signup_setups VALUES ('2026-12-02T00:00:00Z', 2);
            INSERT INTO signup_setups VALUES (NULL, 2);
            """
        )
    check_signup_alerts(alerts_db, state, delivered.append, spacing=0)
    assert delivered == [SignupAlert(2, "Second workspace")]
    assert checkpoint.read_text() == "2\n"

    with sqlite3.connect(alerts_db) as connection:
        connection.executescript(
            """
            INSERT INTO workspaces VALUES (3, 'Third workspace');
            INSERT INTO signup_setups VALUES ('2026-12-03T00:00:00Z', 3);
            INSERT INTO workspaces VALUES (4, 'Fourth workspace');
            INSERT INTO signup_setups VALUES ('2026-12-04T00:00:00Z', 4);
            """
        )

    def unreliable(alert):
        if alert.workspace_id == 4:
            raise SignupAlertError("delivery failed")
        delivered.append(alert)

    with pytest.raises(SignupAlertError, match="delivery failed"):
        check_signup_alerts(alerts_db, state, unreliable, spacing=0)
    assert delivered[-1] == SignupAlert(3, "Third workspace")
    assert checkpoint.read_text() == "3\n"

    check_signup_alerts(alerts_db, state, delivered.append, spacing=0)
    assert [alert.workspace_id for alert in delivered] == [2, 3, 4]
    assert checkpoint.read_text() == "4\n"

    credentials = tmp_path / "telegram.json"
    credentials.write_text(
        json.dumps({"token": "123:test-token", "chat_id": 1234}),
        encoding="utf-8",
    )
    credentials.chmod(0o600)
    destination = parse_telegram_credentials(credentials)

    def telegram(request):
        assert str(request.url) == "https://api.telegram.org/bot123:test-token/sendMessage"
        body = json.loads(request.content)
        assert body["text"] == "New Easley signup: Cafe Studio"
        assert body["reply_markup"]["inline_keyboard"] == [
            [
                {
                    "text": "Open in Admin",
                    "url": "https://fixture.easley.test/admin/workspaces/7",
                }
            ]
        ]
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(telegram)) as client:
        destination.send_signup(client, "https://fixture.easley.test", SignupAlert(7, "Cafe Studio"))
    credentials.chmod(0o644)
    with pytest.raises(SignupAlertError, match="private regular file"):
        parse_telegram_credentials(credentials)


def _env_file(tmp_path, name="dev.env", **overrides):
    values = {
        "EASLEY_ENV": "dev",
        "BASE_URL": "http://localhost:8080",
        "SITE_DOMAIN": "lvh.me",
        "SITE_PORT": "8080",
        "DB_PATH": str(tmp_path / "easley.db"),
        "SOURCES_DIR": str(tmp_path / "sources"),
        "DATA_DIR": str(tmp_path / "data"),
        "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
    }
    values.update({key: str(value) for key, value in overrides.items()})
    path = tmp_path / name
    path.write_text(
        "".join(f"{key}={value}\n" for key, value in values.items()),
        encoding="utf-8",
    )
    return path, values


def _production_env(tmp_path, **overrides):
    values = {
        "EASLEY_ENV": "prod",
        "BASE_URL": "https://easley.test",
        "SITE_DOMAIN": "apps.example.test",
        "BEHIND_PROXY": "true",
        "LISTEN_HTTP": "127.0.0.1:8080",
        "SMTP_HOST": "smtp.easley.test",
        "SMTP_FROM": "noreply@easley.test",
        "DB_PATH": str(tmp_path / "easley.db"),
        "SOURCES_DIR": str(tmp_path / "sources"),
        "DATA_DIR": str(tmp_path / "data"),
        "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
    }
    values.update({key: str(value) for key, value in overrides.items()})
    path = tmp_path / "prod.env"
    path.write_text(
        "".join(f"{key}={value}\n" for key, value in values.items()),
        encoding="utf-8",
    )
    return path, values


def _run_reset(env_file, *args):
    with patch.dict("os.environ", {}, clear=True):
        return operator.main(["reset", "-env", str(env_file), *args])


def test_reset_refuses_missing_confirmation_and_production_before_changes(tmp_path, capsys):
    source_dir = tmp_path / "sources"
    data_dir = tmp_path / "data"
    submissions_dir = tmp_path / "submissions"
    for directory in (source_dir, data_dir, submissions_dir):
        directory.mkdir()
        (directory / "sentinel").write_text("keep", encoding="utf-8")
    env_file, _ = _env_file(tmp_path)
    lock_file = installation_lock.lock_path(tmp_path / "easley.db")

    assert _run_reset(env_file) == 1
    captured = capsys.readouterr()
    assert "without -yes" in captured.err
    assert not (tmp_path / "easley.db").exists()
    assert not lock_file.exists()
    assert all(
        (directory / "sentinel").read_text(encoding="utf-8") == "keep"
        for directory in (source_dir, data_dir, submissions_dir)
    )

    prod_env, _ = _production_env(tmp_path)
    assert _run_reset(prod_env, "-yes") == 1
    captured = capsys.readouterr()
    assert "development" in captured.err
    assert not (tmp_path / "easley.db").exists()
    assert not lock_file.exists()
    assert all(
        (directory / "sentinel").read_text(encoding="utf-8") == "keep"
        for directory in (source_dir, data_dir, submissions_dir)
    )


def test_reset_refuses_unsafe_paths_before_creating_database_or_lock(tmp_path):
    def configured(**overrides):
        values = {
            "EASLEY_ENV": "dev",
            "DB_PATH": str(tmp_path / "easley.db"),
            "SOURCES_DIR": str(tmp_path / "sources"),
            "DATA_DIR": str(tmp_path / "data"),
            "SUBMISSIONS_DIR": str(tmp_path / "submissions"),
        }
        values.update({key: str(value) for key, value in overrides.items()})
        return load_config(None, values)

    real = tmp_path / "real-source"
    real.mkdir()
    (real / "sentinel").write_text("keep", encoding="utf-8")
    (real / "nested").mkdir()
    (real / "data").mkdir()
    link = tmp_path / "linked-source"
    link.symlink_to(real)
    nested_link = tmp_path / "nested-link"
    nested_link.symlink_to(real / "nested")
    unrelated = tmp_path / "data"
    unrelated.mkdir()
    (unrelated / "sentinel").write_text("keep", encoding="utf-8")
    cases = (
        (configured(SOURCES_DIR=str(link)), "unsafe storage path"),
        (configured(SOURCES_DIR=str(link / "nested")), "unsafe storage path"),
        (configured(DB_PATH=str(link / "easley.db")), "symbolic link database path"),
        (configured(DATA_DIR=str(nested_link / ".." / "data")), "unsafe storage path"),
        (configured(SOURCES_DIR="/"), "unsafe storage path"),
        (
            configured(
                DATA_DIR=str(tmp_path / "root"),
                DB_PATH=str(tmp_path / "root" / "easley.db"),
                SOURCES_DIR=str(tmp_path / "other-sources"),
                SUBMISSIONS_DIR=str(tmp_path / "other-submissions"),
            ),
            "overlaps storage path",
        ),
        (
            configured(
                SOURCES_DIR=str(tmp_path / "shared"),
                DATA_DIR=str(tmp_path / "shared" / "nested"),
                SUBMISSIONS_DIR=str(tmp_path / "outer-submissions"),
            ),
            "storage paths overlap",
        ),
    )
    for config, message in cases:
        with pytest.raises(ConfigError, match=message):
            operator._reset(config, confirmed=True)
        assert not (tmp_path / "easley.db").exists()
        assert not installation_lock.lock_path(tmp_path / "easley.db").exists()
    assert (real / "sentinel").read_text(encoding="utf-8") == "keep"
    assert (unrelated / "sentinel").read_text(encoding="utf-8") == "keep"


def test_reset_clears_development_database_and_roots_without_following_symlinks(
    tmp_path, capsys, monkeypatch,
):
    sources = tmp_path / "sources"
    data = tmp_path / "data"
    submissions = tmp_path / "submissions"
    for directory in (sources, data, submissions):
        directory.mkdir()
    (sources / "nested").mkdir()
    (sources / "nested" / "file.txt").write_text("source", encoding="utf-8")
    (data / "app-data").write_text("data", encoding="utf-8")
    (submissions / "pending").write_text("staging", encoding="utf-8")
    victim = tmp_path / "victim.txt"
    victim.write_text("unchanged", encoding="utf-8")
    (data / "link-out").symlink_to(victim)
    db_path = tmp_path / "easley.db"
    database = Database(db_path, initialize=True)
    database.close()
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "INSERT INTO waitlist_signups "
            "(name, email, use_case, team_size, created_at) "
            "VALUES ('Example', 'example@example.test', '', '', '2026-01-01T00:00:00Z')"
        )
    env_file, _ = _env_file(tmp_path)
    caller_data = tmp_path / "caller-data"
    caller_data.mkdir()
    (caller_data / "sentinel").write_text("keep", encoding="utf-8")
    monkeypatch.setenv("DATA_DIR", str(caller_data))

    assert _run_reset(env_file, "-yes") == 0
    assert "reset complete" in capsys.readouterr().out
    assert (caller_data / "sentinel").read_text(encoding="utf-8") == "keep"
    for directory in (sources, data, submissions):
        assert directory.is_dir()
        assert list(directory.iterdir()) == []
    assert victim.read_text(encoding="utf-8") == "unchanged"
    with sqlite3.connect(db_path) as connection:
        assert connection.execute("SELECT count(*) FROM waitlist_signups").fetchone()[0] == 0
    lock_file = installation_lock.lock_path(db_path)
    assert lock_file.is_file()
    assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600


def test_reset_refuses_while_running_service_holds_installation_lock(tmp_path, capsys):
    sources = tmp_path / "sources"
    data = tmp_path / "data"
    submissions = tmp_path / "submissions"
    for directory in (sources, data, submissions):
        directory.mkdir()
        (directory / "sentinel").write_text("keep", encoding="utf-8")
    db_path = tmp_path / "easley.db"
    database = Database(db_path, initialize=True)
    database.close()
    original = db_path.read_bytes()
    env_file, _ = _env_file(tmp_path)

    with _held_installation_lock(db_path, exclusive=False):
        assert _run_reset(env_file, "-yes") == 1
        assert "installation lock" in capsys.readouterr().err
        assert db_path.read_bytes() == original
        assert all(
            (directory / "sentinel").read_text(encoding="utf-8") == "keep"
            for directory in (sources, data, submissions)
        )

    assert _run_reset(env_file, "-yes") == 0
    capsys.readouterr()
    for directory in (sources, data, submissions):
        assert list(directory.iterdir()) == []


def _write_executable(path, content):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def _run_host_check(
    tmp_path, *, unit_status=0, easley_body="exit 0", timeout="5", easley_path=None,
    health_host="easley.test",
):
    data = tmp_path / "data"
    backups = tmp_path / "backups"
    bin_dir = tmp_path / "bin"
    data.mkdir(parents=True)
    snapshot = backups / "easley-backup-fixture"
    snapshot.mkdir(parents=True)
    (snapshot / "database.sqlite").write_bytes(b"fixture")
    (snapshot / "manifest.json").write_text("{}", encoding="utf-8")
    _write_executable(
        bin_dir / "systemctl", f"#!/bin/sh\nexit {unit_status}\n"
    )
    _write_executable(
        bin_dir / "df",
        "#!/bin/sh\n"
        "printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n"
        "stub 100 10 90 10%% /\\n'\n",
    )
    curl_log = tmp_path / "curl-args.log"
    _write_executable(
        bin_dir / "curl",
        "#!/bin/sh\n"
        'printf "%s\\n" "$@" > "$STUB_CURL_LOG"\n',
    )
    log = tmp_path / "easley-args.log"
    if easley_path is None:
        easley_path = tmp_path / "easley-stub"
        _write_executable(
            easley_path,
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" >> "$STUB_EASLEY_LOG"\n'
            'printf "%s\\n" "raw-rule-sentinel" >&2\n'
            f"{easley_body}\n",
        )
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "EASLEY_DATA_DIR": str(data),
        "EASLEY_BACKUP_DIR": str(backups),
        "EASLEY_HEALTH_URL": "http://127.0.0.1:8080/healthz",
        "EASLEY_BIN": str(easley_path),
        "EASLEY_NETWORK_CHECK_TIMEOUT": timeout,
        "STUB_EASLEY_LOG": str(log),
        "STUB_CURL_LOG": str(curl_log),
    }
    if health_host is not None:
        env["EASLEY_HEALTH_HOST"] = health_host
    script = Path(__file__).resolve().parents[1] / "scripts" / "host-check.sh"
    completed = subprocess.run(
        ["sh", str(script)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return completed, log


def test_host_check_uses_the_configured_health_hostname(tmp_path):
    hostname = "control.example.com"
    completed, _ = _run_host_check(tmp_path, health_host=hostname)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    arguments = (tmp_path / "curl-args.log").read_text().splitlines()
    assert arguments[-1] == "http://127.0.0.1:8080/healthz"
    assert arguments[arguments.index("-H") + 1] == f"Host: {hostname}"


def test_host_check_fails_on_missing_command_privileges_and_timeout(tmp_path):
    missing, _ = _run_host_check(
        tmp_path / "missing",
        unit_status=0,
        easley_path=tmp_path / "missing-easley",
    )
    assert missing.returncode != 0
    assert "easley command missing" in missing.stdout
    assert "raw-rule-sentinel" not in missing.stdout + missing.stderr

    denied, denied_log = _run_host_check(
        tmp_path / "denied",
        unit_status=0,
        easley_body='echo "Operation not permitted" >&2\nexit 1',
    )
    assert denied.returncode != 0
    assert "insufficient privileges" in denied.stdout
    assert "raw-rule-sentinel" not in denied.stdout + denied.stderr
    assert denied_log.read_text(encoding="utf-8").strip() == "network-init -check"

    started = time.monotonic()
    timed_out, timeout_log = _run_host_check(
        tmp_path / "timeout",
        unit_status=0,
        easley_body="exec sleep 5",
        timeout="1",
    )
    assert time.monotonic() - started < 5
    assert timed_out.returncode != 0
    assert "timed out after 1s" in timed_out.stdout
    assert "raw-rule-sentinel" not in timed_out.stdout + timed_out.stderr
    assert timeout_log.read_text(encoding="utf-8").strip() == "network-init -check"
