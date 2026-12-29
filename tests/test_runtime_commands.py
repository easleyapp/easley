import os
import signal
import sys
import threading
import time

import pytest

from easley_core.runtime.commands import CommandRunner, ProcessRunner
from easley_core.runtime.inspection import (
    InspectionError,
    parse_nginx_listens,
    parse_port_map_json,
    parse_proc_net,
    parse_process_report,
    parse_scale_web,
)

pytestmark = pytest.mark.p3


def test_fixed_argv_is_bounded_and_cancelable(tmp_path):
    runner = ProcessRunner()
    assert isinstance(runner, CommandRunner)

    marker = tmp_path / "not-created"
    literal = f"$(touch {marker})"
    result = runner.run(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write(sys.argv[1]); "
            "sys.stderr.write('err'); sys.exit(3)",
            literal,
        ],
        output_limit=4096,
    )
    assert result.stdout == literal.encode()
    assert result.stderr == b"err"
    assert result.returncode == 3
    assert not result.ok
    assert not marker.exists()

    bounded = runner.run(
        [sys.executable, "-c", "import sys; sys.stdout.write('x' * 1000 + 'END')"],
        output_limit=16,
    )
    assert len(bounded.stdout) == 16
    assert bounded.stdout.endswith(b"END")
    assert bounded.truncated

    cancel = threading.Event()
    timer = threading.Timer(0.1, cancel.set)
    timer.start()
    try:
        stopped = runner.run(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            cancel=cancel,
        )
    finally:
        timer.cancel()
    assert stopped.cancelled
    assert not stopped.ok


def test_timeout_releases_inherited_pipes_and_inspection_rejects_bad_reports(tmp_path):
    pid_file = tmp_path / "descendant.pid"
    script = (
        "import os, sys, time\n"
        "child = os.fork()\n"
        "if child == 0:\n"
        "    os.setsid()\n"
        "    with open(sys.argv[1], 'w') as handle:\n"
        "        handle.write(str(os.getpid()))\n"
        "    time.sleep(30)\n"
        "    os._exit(0)\n"
        "time.sleep(30)\n"
    )
    started = time.monotonic()
    result = ProcessRunner(kill_grace=0.2).run(
        [sys.executable, "-c", script, str(pid_file)],
        timeout=0.15,
    )
    elapsed = time.monotonic() - started
    assert result.timed_out
    assert not result.ok
    assert result.returncode != 0
    assert elapsed < 5

    descendant = None
    try:
        for _ in range(100):
            if pid_file.exists():
                descendant = int(pid_file.read_text())
                break
            time.sleep(0.01)
        assert descendant is not None
        os.kill(descendant, 0)
    finally:
        if descendant is not None:
            try:
                os.kill(descendant, signal.SIGKILL)
            except ProcessLookupError:
                pass

    report = parse_process_report(
        '{"deployed": "true", "processes": "1", "running": "mixed",'
        ' "status-web": "running (CID: ABC123456789)"}'
    )
    assert report.deployed and report.deployed_read
    assert report.processes == 1 and report.processes_read
    assert report.containers[0].cid == "abc123456789"
    with pytest.raises(InspectionError):
        parse_process_report('{"status-web": "not a docker state"}')
    assert parse_scale_web("[]") == 0
    assert parse_port_map_json(
        '[{"scheme": "http", "host_port": 8080, "container_port": 5000}]'
    ) == ("http:8080:5000",)

    listen = parse_nginx_listens("server {\n    listen 127.0.0.1:8080;\n}", 8080)
    assert listen.listeners == ("127.0.0.1:8080",)
    assert listen.problem == ""
    assert parse_proc_net(
        "  sl  local_address rem_address st\n"
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000",
        ipv6=False,
        port=8080,
    ) == ("127.0.0.1:8080",)
    assert parse_proc_net(
        "  sl  local_address rem_address st\n"
        "   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A",
        ipv6=True,
        port=8080,
    ) == ("[::1]:8080",)
