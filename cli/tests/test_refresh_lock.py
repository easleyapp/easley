"""Cross-process refresh locking and persisted rotation."""

import json
import multiprocessing
import shutil
import stat
import time
from datetime import UTC, datetime

from easley_cli import auth
from easley_cli.transport import Response


def _transport(counter, payload):
    def call(method, url, headers, body, timeout):
        with counter.get_lock():
            counter.value += 1
        time.sleep(0.2)
        return Response(
            status=200,
            headers={"Content-Type": "application/json"},
            body=json.dumps(payload).encode(),
        )

    return call


def _refresh_in_child(path, server, audience, counter, payload, queue):
    def now():
        return datetime(2026, 12, 1, tzinfo=UTC)

    store = auth.TokenStore(
        path,
        server,
        audience,
        transport=_transport(counter, payload),
        now=now,
    )
    queue.put(store.access_token())


def test_two_processes_refresh_once_and_persist_the_rotation(cli_sample, tmp_path):
    config_dir = tmp_path / "config"
    shutil.copytree(cli_sample / "config", config_dir)
    path = auth.token_path(config_dir, "default")
    original = auth.load_tokens(path)
    payload = {
        "access_token": "rotated-access-token",
        "refresh_token": "rotated-refresh-token",
        "token_type": "Bearer",
        "scope": "apps:read apps:manage",
        "expires_in": 3600,
    }

    context = multiprocessing.get_context("fork")
    counter = context.Value("i", 0)
    queue = context.Queue()
    processes = [
        context.Process(
            target=_refresh_in_child,
            args=(
                path,
                original.server,
                original.audience,
                counter,
                payload,
                queue,
            ),
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    results = [queue.get(timeout=15) for _ in processes]
    for process in processes:
        process.join(timeout=15)
        assert process.exitcode == 0

    assert counter.value == 1
    assert results == ["rotated-access-token", "rotated-access-token"]

    persisted = auth.load_tokens(path)
    assert persisted.access_token == "rotated-access-token"
    assert persisted.refresh_token == "rotated-refresh-token"
    assert persisted.expires_at == datetime(2026, 12, 1, 1, tzinfo=UTC)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert original.refresh_token not in path.read_text()

    # A later caller reads the rotated credential without another refresh.
    store = auth.TokenStore(
        path,
        original.server,
        original.audience,
        transport=_transport(counter, payload),
        now=lambda: datetime(2026, 12, 1, tzinfo=UTC),
    )
    assert store.access_token() == "rotated-access-token"
    assert counter.value == 1
