import json
from datetime import UTC, datetime

import pytest

from easley_cli import auth, deploy, inventory


@pytest.fixture(scope="session")
def cli_sample(tmp_path_factory):
    root = tmp_path_factory.mktemp("cli-sample")
    config = root / "config"
    project = root / "project"
    (project / "web").mkdir(parents=True)
    (project / ".dockerignore").write_text("node_modules\n")
    (project / "Dockerfile").write_text("FROM scratch\n")
    (project / "README.md").write_text("Deployment fixture.\n" * 20)
    (project / "notes.txt").write_text("An unfinished upload.\n")
    (project / "web/index.html").write_text("<h1>Sample</h1>\n")
    files = inventory.scan(project)

    server = "https://easley.example.test"
    moment = datetime(2026, 11, 30, 10, tzinfo=UTC)
    registration = dict(
        server=server, audience=server + "/api", issuer=server,
        client_id="easley-test-client", token_endpoint=server + "/oauth/token",
        scopes=["apps:read", "apps:manage"],
    )
    context = auth.Context(name="default", created_at=moment, **registration)
    auth.save_config(config, auth.Config(active=context.name, contexts={context.name: context}))
    auth.save_tokens(auth.token_path(config, context.name), auth.Tokens(
        **registration, access_token="fixture-access", refresh_token="fixture-refresh",
        scope="apps:read apps:manage", expires_at=moment.replace(minute=15),
        email="cli-fixture@example.test", workspace_id="42", workspace_kind="personal",
        workspace_name="CLI Fixture",
    ))

    app_id = "app_" + "1" * 32
    submission_id = "op_" + "2" * 32
    upload_id = "up_" + "3" * 32
    state = deploy.State(
        version=1, server=server, context=context.name, root=str(project),
        app_id=app_id, app_name="sample", phase="begun", base_version=3,
        submission_id=submission_id, submission_revision=5,
        begin_request_id="sample-begin", begin_request_at=moment.replace(minute=18),
        files=files.entries, inventory_hash=files.inventory_digest, updated_at=moment.replace(minute=21),
        uploads={"README.md": deploy.UploadIntent(
            request_id="sample-open", expected_revision=5, upload_id=upload_id,
        )},
    )
    deploy.StateStore(config).save(state)
    entries = [entry.to_mapping() for entry in files.entries]
    manifest = {
        "server": server, "context": context.name, "project_root": str(project),
        "partial_deployment": {
            "app_id": app_id, "submission_id": submission_id, "submission_revision": 5,
            "base_version": 3, "files": entries,
            "server_seed": {
                "app": {
                    "app_id": app_id, "name": state.app_name, "url": "https://sample.example.test",
                    "status": "running", "desired": "running", "availability": "running",
                    "public": False, "can_edit": True, "source_version": 3,
                    "active_version": 3, "control_revision": 4,
                },
                "completed_files": entries[:2],
                "uploads": [{
                    "upload_id": upload_id, "path": "README.md",
                    "offset": 200, "expected_size": entries[2]["size"],
                }],
                "pending_open_request_ids": [
                    {"path": entry.path, "request_id": deploy.stable_id(
                        "open", submission_id, entry.path, entry.sha256,
                    )}
                    for entry in files.entries[3:]
                ],
            },
        },
    }
    (root / "manifest.json").write_text(json.dumps(manifest))
    return root
