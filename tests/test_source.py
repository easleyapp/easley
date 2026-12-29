"""Verify source bytes, packaging and native Git history."""

from __future__ import annotations

import base64
import io
import os
import shlex
import shutil
import tarfile
import time
from datetime import UTC, datetime

import pytest

from easley_core.source import (
    GitFile,
    GitTimeout,
    Input,
    ManifestError,
    Metadata,
    RawFile,
    SourceError,
    Store,
    digest_files,
    is_binary_path,
    pack,
    parse_manifest,
    validate_bytes,
    validate_files,
)
from easley_core.source.gitstore import Conflict, encode_metadata

APP_ID = "app_0123456789abcdef0123456789abcdef"


def _reference_files() -> list[tuple[str, bytes]]:
    return [
        ("Dockerfile", b"FROM scratch\n"),
        ("bin/data.bin", bytes([0, 1, 2, 10, 13, 127, 128, 254, 255])),
        (
            "assets/naïve/ファイル.txt",
            b"unicode\nno final newline",
        ),
        ("empty.txt", b""),
    ]


def test_source_identity_and_packaging_preserve_bytes(tmp_path):
    files = _reference_files()
    validated = validate_bytes(
        [RawFile(path, content) for path, content in files]
    )
    assert [(item.path, item.content) for item in validated.files] == sorted(
        files
    )
    assert digest_files(validated.files) == validated.digest
    assert is_binary_path("logo.PNG") and not is_binary_path("logo.svg")

    transferred = validate_files(
        [
            Input("Dockerfile", "FROM scratch\n", "utf8"),
            Input(
                "bin/data.bin",
                base64.b64encode(files[1][1]).decode("ascii"),
                "base64",
            ),
            Input(files[2][0], files[2][1].decode("utf-8"), "utf8"),
            Input("empty.txt", "", "utf8"),
        ]
    )
    assert transferred.digest == validated.digest

    manifest = parse_manifest(
        b'{"runtime":{"port":8080,"healthPath":"/ready"},'
        b'"secrets":["SOURCE_API_KEY"],'
        b'"outboundHosts":["api.example.com"]}'
    )
    assert manifest.runtime.port == 8080
    assert manifest.runtime.health_path == "/ready"
    assert manifest.secrets == ["SOURCE_API_KEY"]
    assert manifest.outbound_hosts == ["api.example.com"]
    for invalid in (
        b'{"runtime":{"language":"python"}}',
        b'{"runtime":{"healthPath":"//example.com/ready"}}',
        b'{"runtime":{"healthPath":"/dir/../ready"}}',
        b'{"runtime":{"healthPath":"/ready\\u00a0"}}',
        b'{}\x1e',
        b'{"secrets":["lowercase"]}',
        b'{"outboundHosts":["169.254.169.254"]}',
        b'{"runtime":{"port":8080}}{"runtime":{}}',
    ):
        with pytest.raises(ManifestError):
            parse_manifest(invalid)

    # Reject unsafe paths as supplied, before any filesystem normalization.
    for path in ("../escape", "/root", "a//b", "a/./b", "dir with space/file.txt"):
        with pytest.raises(SourceError):
            validate_bytes([RawFile("Dockerfile", b"FROM x\n"), RawFile(path, b"x")])

    project = tmp_path / "project"
    (project / "assets").mkdir(parents=True)
    (project / "Dockerfile").write_text("FROM alpine\n")
    (project / "assets" / "café.js").write_text("nfc\n")
    (project / "empty.txt").write_bytes(b"")
    (project / ".env").write_text("SECRET=1\n")
    (project / "node_modules").mkdir()
    (project / "node_modules" / "x.js").write_text("excluded\n")
    (project / "data").mkdir()
    (project / "data" / "app.db").write_text("excluded\n")
    packaged = pack(project)
    assert [item.path for item in packaged.files] == [
        "Dockerfile",
        "assets/café.js",
        "empty.txt",
    ]

    with tarfile.open(
        fileobj=io.BytesIO(packaged.tar_gz_bytes(project)),
        mode="r:gz",
        encoding="utf-8",
    ) as archive:
        extracted = {
            member.name: archive.extractfile(member).read()
            for member in archive.getmembers()
            if member.isfile()
        }
    assert extracted == {
        "Dockerfile": b"FROM alpine\n",
        "assets/café.js": b"nfc\n",
        "empty.txt": b"",
    }


def test_new_source_inventory_excludes_local_credentials_and_keeps_public_files(tmp_path):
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
    public = ("nested/.env.example", "nested/certificate.pem", "nested/id_ed25519.pub")
    contents = dict.fromkeys(credentials + public, "test-only-value\n")
    contents["nested/private.pem"] = "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n"
    contents["nested/certificate.pem"] = "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
    contents["Dockerfile"] = "FROM scratch\n"
    inputs = [Input("Dockerfile", "FROM scratch\n", "utf8")]
    inputs.extend(Input(path, contents[path], "utf8") for path in public)
    safe = validate_files(inputs)
    for path in (*credentials, "nested/private.pem"):
        with pytest.raises(SourceError) as exc:
            validate_files([*inputs, Input(path, contents[path], "utf8")])
        assert exc.value.issues[0].path == path
        assert "test-only-value" not in str(exc.value)
        # Stored trees keep their original bytes through validation and restore.
        raw = [RawFile(item.path, item.content.encode()) for item in inputs]
        assert len(validate_bytes([*raw, RawFile(path, b"historic")]).files) == len(raw) + 1

    for path, content in contents.items():
        file = tmp_path / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content)
    packaged = pack(tmp_path)
    assert packaged.digest == safe.digest
    assert {file.path for file in packaged.files} == {*public, "Dockerfile"}


def test_native_history_preserves_source_and_cancels_process_group(
    tmp_path, monkeypatch
):
    real_git = shutil.which("git")
    if real_git is None:
        pytest.skip("git is not installed")

    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(
        "[core]\n\tautocrlf = true\n[commit]\n\tgpgSign = true\n"
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))

    sources = tmp_path / "sources"
    sources.mkdir(mode=0o700)
    store = Store(sources)
    store.ensure(APP_ID)
    assert store.head(APP_ID) == ""

    files = _reference_files()
    metadata = Metadata(
        version=1,
        author_id=42,
        created_at=datetime(2023, 11, 14, 22, 13, 21, 750000, tzinfo=UTC),
        digest=validate_bytes([RawFile(path, content) for path, content in files]).digest,
        summary='Revision "é" <a&b>\u2028\u2029',
        submission_id="sub_1",
    )
    assert (
        '"summary":"Revision \\"é\\" \\u003ca\\u0026b\\u003e\\u2028\\u2029"'.encode()
        in encode_metadata(metadata)
    )
    commit = store.create(
        APP_ID, "", [GitFile(path, content) for path, content in files], metadata
    )
    assert store.head(APP_ID) == ""

    parsed, read_files = store.read(APP_ID, commit)
    assert parsed.id == commit and parsed.parent == ""
    assert parsed.metadata.digest == metadata.digest
    assert parsed.metadata.summary == metadata.summary
    assert parsed.metadata.created_at.rfc3339() == "2023-11-14T22:13:21.75Z"
    assert [(item.path, item.content) for item in read_files] == sorted(files)

    store.accept(APP_ID, "", commit)
    assert store.head(APP_ID) == commit
    store.accept(APP_ID, "", commit)

    second = store.create(
        APP_ID,
        commit,
        [
            GitFile("Dockerfile", b"FROM scratch # 2\n"),
            GitFile("dir with space/naïve.txt", b"git grammar\n"),
        ],
        Metadata(
            version=2,
            author_id=43,
            created_at=datetime(2023, 11, 14, 22, 13, 22, tzinfo=UTC),
            digest="0" * 63 + "2",
            summary="Revision 2",
            submission_id="sub_2",
        ),
    )
    with pytest.raises(Conflict):
        store.accept(APP_ID, "", second)
    store.accept(APP_ID, commit, second)
    assert store.head(APP_ID) == second
    _, second_files = store.read(APP_ID, second)
    assert ("dir with space/naïve.txt", b"git grammar\n") in [
        (item.path, item.content) for item in second_files
    ]

    fake_dir = tmp_path / "fake-bin"
    fake_dir.mkdir()
    fake_git = fake_dir / "git"
    fake_git.write_text(
        "#!/bin/sh\n"
        "for arg in \"$@\"; do\n"
        "  if [ \"$arg\" = \"fast-import\" ]; then sleep 30; exit 0; fi\n"
        "done\n"
        f"exec {shlex.quote(real_git)} \"$@\"\n"
    )
    fake_git.chmod(0o700)
    monkeypatch.setenv(
        "PATH", f"{fake_dir}{os.pathsep}{os.environ.get('PATH', '')}"
    )

    cancel_sources = tmp_path / "cancel-sources"
    cancel_sources.mkdir(mode=0o700)
    cancel_store = Store(cancel_sources)
    cancel_store.ensure(APP_ID)
    started = time.monotonic()
    with pytest.raises(GitTimeout):
        cancel_store.create(
            APP_ID,
            "",
            [GitFile("Dockerfile", b"FROM scratch\n")],
            metadata,
            timeout=0.25,
        )
    assert time.monotonic() - started < 10
    assert cancel_store.head(APP_ID) == ""
