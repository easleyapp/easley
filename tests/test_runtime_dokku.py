import json
import os
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from easley_core.runtime.commands import CommandResult
from easley_core.runtime.dokku import (
    DeployFailure,
    DeployRequest,
    Dokku,
    InspectRequest,
    LifecycleRequest,
    NetworkMaintenanceRequest,
    ProviderCommandError,
    ResourceBounds,
    ReuseUnverified,
    RolloutConfig,
    SourceIdentity,
    prepare_handle,
)

pytestmark = pytest.mark.p3

APP_ID = "app_" + "1" * 32
IMAGE_ID = "sha256:" + "a" * 64
UPDATED_IMAGE_ID = "sha256:" + "d" * 64
CONTAINER_ID = "b" * 64
DIGEST = "c" * 64
PORT = 20001
ORIGIN = "alpha"
WORKSPACE = 1


class FakeDokkuRunner:
    """Serve one coherent provider state without touching Docker or Dokku."""

    def __init__(self, app: str, source_dir: Path) -> None:
        self.app = app
        self.source_dir = source_dir
        self.apps: set[str] = set()
        self.marker = ""
        self.running = False
        self.deployed = False
        self.scale = 0
        self.restore = "true"
        self.ports = False
        self.proxy_port = ""
        self.images: dict[str, str] = {}
        self.versions: dict[str, str] = {}
        self.image = ""
        self.reject_candidate = False
        self.deploy_options: list[str] = []
        self.calls: list[tuple[str, ...]] = []
        self.staged_check: Path | None = None
        self.dokku_root = source_dir.parent / "dokku"
        for plugin, hook in (
            ("app-json", "app-json-get-content"),
            ("registry", "deployed-app-image-tag"),
            ("nginx-vhosts", "scheduler-post-deploy-process"),
        ):
            original = self.dokku_root / "plugins" / "enabled" / plugin / hook
            original.parent.mkdir(parents=True)
            original.write_text("#!/bin/sh\nprintf '%s' original\n")
            original.chmod(0o755)
        (self.dokku_root / "plugins" / "config.toml").touch()

    def run(self, argv, *, timeout=None, cancel=None, stdin=None) -> CommandResult:
        args = tuple(argv)
        self.calls.append(args)
        name = args[0]
        if name == "docker":
            return self._docker(args)
        if name == "sudo":
            return self._deploy(args)
        return self._dokku(args)

    def _result(self, argv, stdout="", stderr="", code=0) -> CommandResult:
        return CommandResult(
            argv=argv,
            returncode=code,
            stdout=stdout.encode(),
            stderr=stderr.encode(),
        )

    def _ok(self, argv, stdout="") -> CommandResult:
        return self._result(argv, stdout=stdout)

    def _fail(self, argv, message: str) -> CommandResult:
        return self._result(argv, stderr=message, code=1)

    def _dokku(self, args) -> CommandResult:
        sub = args[1]
        if sub == "version":
            return self._ok(args, "dokku version 0.38.33\n")
        if sub == "apps:list":
            return self._ok(args, "\n".join(sorted(self.apps)) + "\n")
        if sub == "apps:create":
            self.apps.add(args[2])
            (self.dokku_root / "data" / "app-json" / self.app).mkdir(parents=True)
            return self._ok(args)
        if sub == "apps:destroy":
            self.apps.discard(args[-1])
            return self._ok(args)
        if sub == "config:get":
            if args[2] != self.app or args[3] != "EASLEY_APP_ID":
                return self._fail(args, "unknown config key")
            return self._ok(args, self.marker)
        if sub == "config:set":
            self.marker = args[-1].partition("=")[2]
            return self._ok(args)
        if sub == "config:keys":
            return self._ok(args, "")
        if sub == "scheduler:report":
            return self._ok(args, "docker-local\n")
        if sub == "docker-options:clear":
            self.deploy_options = []
            return self._ok(args)
        if sub == "docker-options:add":
            self.deploy_options = list(args[4:])
            return self._ok(args)
        if sub == "docker-options:report":
            if "--docker-options-build" in args:
                return self._ok(args, "")
            return self._ok(args, " ".join(self.deploy_options) + "\n")
        if sub == "network:create":
            return self._ok(args)
        if sub == "network:set":
            return self._ok(args)
        if sub == "network:report":
            if "--network-computed-initial-network" in args:
                return self._ok(args, f"easley-ws-{WORKSPACE}\n")
            return self._ok(args, f"easley-ws-{WORKSPACE}\n")
        if sub == "storage:mount":
            return self._ok(args)
        if sub == "ps:report":
            if "--ps-computed-skip-deploy" in args:
                return self._ok(args, "false\n")
            if "--deployed" in args:
                return self._ok(args, "true\n" if self.deployed else "false\n")
            if "--restore" in args:
                return self._ok(args, self.restore + "\n")
            status = (
                f"running (CID: {CONTAINER_ID[:12]})"
                if self.running
                else f"exited (CID: {CONTAINER_ID[:12]})"
            )
            payload = {
                "deployed": "true" if self.deployed else "false",
                "processes": "1" if self.running else "0",
                "running": "true" if self.running else "false",
                "status-web": status,
            }
            return self._ok(args, json.dumps(payload))
        if sub == "ps:scale":
            if "--format" in args:
                payload = [{"process_type": "web", "quantity": self.scale}]
                return self._ok(args, json.dumps(payload))
            if "--replace" in args:
                self.scale = 0
                self.running = False
            elif args[-1] == "web=1":
                self.scale = 1
                if "--skip-deploy" not in args:
                    self.running = True
            return self._ok(args)
        if sub == "ps:stop":
            self.running = False
            return self._ok(args)
        if sub == "ps:restart":
            self.running = True
            return self._ok(args)
        if sub == "ps:set":
            if args[3] == "restore":
                self.restore = args[4] or "true"
            return self._ok(args)
        if sub == "proxy:set":
            if args[-2] == "proxy-port":
                self.proxy_port = args[-1]
            return self._ok(args)
        if sub == "proxy:report":
            return self._ok(args, json.dumps({
                "enabled": "true", "computed-disabled": "false",
                "computed-type": "nginx", "computed-proxy-port": self.proxy_port,
            }))
        if sub == "domains:report":
            return self._ok(args, '{"app-enabled":"false"}')
        if sub == "nginx:report":
            return self._ok(args, json.dumps({
                "computed-bind-address-ipv4": "127.0.0.1",
                "computed-bind-address-ipv6": "::1",
                "computed-disable-custom-config": "true",
            }))
        if sub in (
            "domains:disable",
            "proxy:enable",
            "proxy:build-config",
            "nginx:set",
            "builder:set",
            "builder-dockerfile:set",
            "checks:enable",
            "checks:set",
            "app-json:set",
        ):
            return self._ok(args)
        if sub == "ports:set":
            self.ports = True
            return self._ok(args)
        if sub == "ports:report":
            entries = (
                [{"scheme": "http", "host_port": PORT, "container_port": 5000}]
                if self.ports
                else []
            )
            return self._ok(args, json.dumps(entries))
        if sub == "nginx:show-config":
            return self._ok(
                args,
                f"server {{\n    listen 127.0.0.1:{PORT};\n}}\n"
                if self.ports
                else "",
            )
        if sub == "builder:report":
            if "--builder-computed-selected" in args:
                return self._ok(args, "dockerfile\n")
            return self._ok(args, "")
        if sub == "checks:report":
            return self._ok(args, "none\n")
        if sub == "app-json:report":
            return self._ok(args, "app.json\n")
        if sub == "registry:report":
            if "--format" in args:
                return self._ok(args, json.dumps({
                    "computed-image-repo": f"dokku/{self.app}",
                    "computed-server": "",
                    "computed-push-on-release": "false",
                }))
            if "--registry-computed-image-repo" in args:
                return self._ok(args, f"dokku/{self.app}\n")
            if "--registry-computed-push-on-release" in args:
                return self._ok(args, "false\n")
            return self._ok(args, "1\n")
        return self._fail(args, f"unexpected dokku command: {args}")

    def _deploy(self, args) -> CommandResult:
        assert args[-4:-1] == ("dokku", "deploy", self.app)
        tag = args[-1]
        plugin_path = Path(next(arg for arg in args if arg.startswith("PLUGIN_PATH=")).partition("=")[2])
        invocation = next(arg for arg in args if arg.startswith("DOKKU_PID=")).partition("=")[2]
        staged = self.dokku_root / "data" / "app-json" / self.app / f"app.json.{invocation}"
        self.staged_check = staged
        enabled = plugin_path / "enabled"
        read_check = enabled / "app-json" / "app-json-get-content"
        assert all(path.stat().st_mode & 0o005 == 0o005 for path in read_check.parents[:3])
        assert (plugin_path / "config.toml").resolve() == self.dokku_root / "plugins" / "config.toml"
        config = json.loads(subprocess.check_output([read_check, self.app]))
        check = config["healthchecks"]["web"][0]
        assert check["name"] == "easley-startup" and check["warn"] is False
        tag_hook = enabled / "registry" / "deployed-app-image-tag"
        assert subprocess.check_output([tag_hook, self.app]).decode().strip() == tag
        early = enabled / "nginx-vhosts" / "scheduler-post-deploy-process"
        assert subprocess.check_output([early, self.app, "web"]) == b""
        assert subprocess.check_output([early, "unrelated", "web"]) == b"original"
        if self.reject_candidate:
            return self._fail(args, "HTTP candidate check rejected")
        staged.replace(staged.with_name("app.json"))
        self.image = self.images[f"dokku/{self.app}:{tag}"]
        self.deployed = True
        self.running = True
        return self._ok(args)

    def _docker(self, args) -> CommandResult:
        if args[1] == "image" and args[2] == "build":
            labels = {
                args[index + 1].partition("=")[0]: args[index + 1].partition("=")[2]
                for index, value in enumerate(args)
                if value == "--label"
            }
            assert labels["app.easley.app.id"] == APP_ID
            assert labels["app.easley.source.digest"] == DIGEST
            version = labels["app.easley.source.version"]
            image_id = {"1": IMAGE_ID, "2": UPDATED_IMAGE_ID, "3": "sha256:" + "e" * 64}[version]
            self.versions[image_id] = version
            self.images[args[args.index("--tag") + 1]] = image_id
            return self._ok(args)
        if args[1:3] == ("image", "tag"):
            self.images[args[-1]] = args[-2]
            return self._ok(args)
        if args[1] == "image" and args[2] == "inspect":
            if args[4] == "{{.Id}}":
                return self._ok(args, self.images[args[-1]] + "\n")
            image = self.images.get(args[-1], args[-1])
            return self._ok(args, f"{image}|{APP_ID}|{self.versions[image]}|{DIGEST}\n")
        if args[1] == "inspect":
            fmt = args[3]
            if ".NetworkSettings.Networks" in fmt:
                return self._ok(
                    args,
                    json.dumps(
                        {
                            f"easley-ws-{WORKSPACE}": {
                                "Aliases": [f"{ORIGIN}.easley.internal"]
                            }
                        }
                    ),
                )
            return self._ok(
                args,
                f"{CONTAINER_ID}|{self.image}|{self.app}\n",
            )
        if args[1] == "ps":
            return self._ok(args, (CONTAINER_ID + "\n") if self.running else "")
        return self._fail(args, f"unexpected docker command: {args}")


def test_deploy_inspect_start_stop_and_destroy_with_fake_provider(tmp_path):
    app = prepare_handle(APP_ID)
    source = tmp_path / "source"
    source.mkdir()
    (source / "Dockerfile").write_text("FROM scratch\n")
    runner = FakeDokkuRunner(app, source)
    policy_workspaces: list[int] = []

    def ensure_policy(workspace_id, *, timeout, cancel):
        policy_workspaces.append(workspace_id)

    def check_health(url, timeout):
        assert runner.running

    provider = Dokku(
        runner,
        health=check_health,
        listen=lambda port: (f"127.0.0.1:{port}",) if runner.ports and runner.running else (),
        network_policy=ensure_policy,
        bounds=ResourceBounds(cpus="0.5", memory="512m", pids=256),
        rollout=RolloutConfig(build_timeout=30, max_duration=60),
        dokku_root=runner.dokku_root,
    )
    request = DeployRequest(
        app_id=APP_ID,
        provider_app=app,
        version=1,
        port=PORT,
        source_dir=source,
        data_dir=tmp_path / "data",
        workspace_id=WORKSPACE,
        source_digest=DIGEST,
        app_origin=ORIGIN,
    )

    umask = os.umask(0o077)
    try:
        result = provider.deploy(request)
    finally:
        os.umask(umask)
    assert result.status == "running"
    assert result.provider_app == app
    assert result.image_id == IMAGE_ID
    assert result.container_id == CONTAINER_ID
    assert result.cutover == "switched"
    assert policy_workspaces == [WORKSPACE]
    assert runner.staged_check is not None and not runner.staged_check.exists()
    assert runner.images[f"dokku/{app}:latest"] == IMAGE_ID
    assert "--network-alias=alpha.easley.internal" in runner.deploy_options

    evidence = provider.inspect(
        InspectRequest(
            app_id=APP_ID,
            provider_app=app,
            port=PORT,
            expected_version=1,
            expected_digest=DIGEST,
        )
    )
    assert evidence.exists and evidence.apps_read
    assert evidence.identity_state == "verified"
    assert evidence.identity_read and evidence.identity_web_read
    assert evidence.routing_state == "verified"
    assert evidence.health_state == "ok"
    assert evidence.port_map_entries == (f"http:{PORT}:5000",)

    update = replace(
        request,
        version=2,
        previous_identity=SourceIdentity(APP_ID, 1, DIGEST, app),
        previous_image_id=IMAGE_ID,
    )
    runner.calls.clear()
    assert provider.deploy(update).image_id == UPDATED_IMAGE_ID
    assert not any(call[1] in ("ports:set", "proxy:build-config") for call in runner.calls)
    assert runner.images[f"dokku/{app}:latest"] == UPDATED_IMAGE_ID

    runner.reject_candidate = True
    runner.proxy_port = str(PORT + 1)
    rejected = replace(
        update,
        version=3,
        health_path="/ready-v3",
        previous_identity=SourceIdentity(APP_ID, 2, DIGEST, app),
        previous_image_id=UPDATED_IMAGE_ID,
    )
    with pytest.raises(DeployFailure) as failure:
        provider.deploy(rejected)
    assert not failure.value.post_cutover
    assert runner.proxy_port == str(PORT)
    assert runner.staged_check is not None and not runner.staged_check.exists()
    assert runner.images[f"dokku/{app}:latest"] == UPDATED_IMAGE_ID

    provider.stop_app(LifecycleRequest(APP_ID, app))
    resume = replace(
        request,
        version=2,
        previous_identity=SourceIdentity(APP_ID, 2, DIGEST, app),
        previous_image_id=UPDATED_IMAGE_ID,
    )
    runner.calls.clear()
    with pytest.raises(ReuseUnverified):
        provider.start_app(replace(resume, version=3))
    assert not any(call[0] == "sudo" for call in runner.calls)

    with pytest.raises(ProviderCommandError):
        provider.start_app(resume)
    assert runner.restore == "false" and not runner.running
    runner.reject_candidate = False
    runner.calls.clear()
    started = provider.start_app(resume)
    assert started.status == "running"
    assert started.image_id == UPDATED_IMAGE_ID
    assert runner.restore == "true"
    assert ("dokku", "ps:scale", "--skip-deploy", app, "web=1") in runner.calls
    assert sum(call[0] == "sudo" for call in runner.calls) == 1
    assert not any(
        call[1] in ("ports:set", "proxy:build-config", "ps:start")
        or call[:3] in (("docker", "image", "build"), ("docker", "image", "tag"))
        for call in runner.calls
    )

    maintained = provider.reconcile_running_network(
        NetworkMaintenanceRequest(
            deploy=DeployRequest(
                app_id=APP_ID,
                provider_app=app,
                version=2,
                port=PORT,
                source_dir=source,
                data_dir=tmp_path / "data",
                workspace_id=WORKSPACE,
                source_digest=DIGEST,
                app_origin=ORIGIN,
                previous_image_id=UPDATED_IMAGE_ID,
                observe=lambda _stage, _out, _done, _duration: None,
            ),
            container_id=CONTAINER_ID,
        )
    )
    assert maintained.status == "running"
    assert maintained.image_id == UPDATED_IMAGE_ID
    assert maintained.container_id == CONTAINER_ID
    assert any(call[1] == "ps:restart" for call in runner.calls)

    provider.stop_app(LifecycleRequest(APP_ID, app))
    assert not runner.running
    assert runner.restore == "false"
    stopped = provider.inspect(InspectRequest(APP_ID, app))
    assert stopped.exists
    assert stopped.scale_read and stopped.scale_web == 0

    provider.destroy_app(LifecycleRequest(APP_ID, app))
    assert app not in runner.apps
    assert not runner.running
