"""Check which source files the CLI prepares for submission."""

from easley_cli.inventory import scan


def test_inventory_excludes_local_credentials_but_keeps_examples_and_public_keys(tmp_path):
    credentials = (
        "nested/.AWS/credentials",
        "nested/.ssh/config",
        "nested/.env.production",
        "nested/.NETRC",
        "nested/private.key",
        "nested/id_ed25519",
        "nested/id_ecdsa",
        "nested/service-account-dev.json",
    )
    public = (
        "nested/.env.example", "nested/certificate.pem",
        "nested/id_ed25519.pub", "nested/id_ecdsa.pub",
    )
    for path in credentials + public + ("Dockerfile",):
        file = tmp_path / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("synthetic\n")
    (tmp_path / ".easleyignore").write_text("!nested/.env.production\n")

    result = scan(tmp_path)

    assert {file.path for file in result.entries} == {*public, "Dockerfile"}
    assert {item.path for item in result.excluded if "credential" in item.rule} == {
        "nested/.AWS/", "nested/.ssh/", *credentials[2:],
    }
