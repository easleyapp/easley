"""Build, inspect and install-smoke the Core and CLI distributions.

Builds source archives and their wheels, verifies the packaged metadata and
assets, and smoke-tests installation with locked dependencies.
"""

from __future__ import annotations

import argparse
import email
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
PACKAGES = {
    "easley-core": {
        "project": "pyproject.toml",
        "dist": "easley_core",
        "source": "src/easley_core",
        "assets": (
            "web/templates/base.html", "web/templates/homepage.html",
            "web/templates/landing_preview.html", "web/static/app.min.css",
            "web/static/htmx.min.js", "web/static/htmx.LICENSE.txt",
            "web/templates/consent.html", "web/templates/partials/form_controls.html",
            "store/schema.sql", "store/invoices.sql",
            "store/api_handoff.sql", "store/domain_setup.sql",
            "store/workspace_policy.sql", "store/member_removal.sql",
            "starters/NOTICE.md", "starters/README.md",
            "starters/assets/_shared/Dockerfile.python",
            "starters/assets/_shared/Dockerfile.static",
            "starters/assets/python/LICENSE",
            "starters/assets/social-links/LICENSE",
            "starters/assets/python/internal/db/migrations/0001_records.sql",
        ),
    },
    "easley-cli": {
        "project": "cli/pyproject.toml",
        "dist": "easley_cli",
        "source": "cli/src/easley_cli",
        "assets": ("commands.py", "deploy.py", "inventory.py", "__main__.py"),
    },
}


def _run(command, *, cwd=ROOT, env=None):
    completed = subprocess.run(
        command, cwd=cwd, env=env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[-1200:]
        raise RuntimeError(
            f"command failed ({completed.returncode}): {' '.join(command)}\n{detail}"
        )
    return completed


def _project(path: str) -> dict:
    return tomllib.loads((ROOT / path).read_text(encoding="utf-8"))["project"]


def _read_wheel(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {
            info.filename: archive.read(info)
            for info in archive.infolist()
            if not info.filename.endswith("/")
        }


def _read_sdist(path: Path, root_name: str) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with tarfile.open(path) as archive:
        for member in archive.getmembers():
            if member.isdir():
                continue
            if not member.isfile():
                raise RuntimeError(f"unsupported sdist member {member.name!r}")
            parts = PurePosixPath(member.name).parts
            if member.name.startswith("/") or ".." in parts or parts[0] != root_name:
                raise RuntimeError(f"unsafe sdist path {member.name!r}")
            extracted = archive.extractfile(member)
            if extracted is None:
                raise RuntimeError(f"cannot read sdist member {member.name!r}")
            files[PurePosixPath(*parts[1:]).as_posix()] = extracted.read()
    return files


def _check_metadata(package: str, files: dict[str, bytes], project: dict, *, wheel: bool) -> None:
    label = f"{package} {'wheel' if wheel else 'sdist'}"
    names = (
        [name for name in files if name.endswith(".dist-info/METADATA")]
        if wheel
        else (["PKG-INFO"] if "PKG-INFO" in files else [])
    )
    if len(names) != 1:
        raise RuntimeError(f"{label}: expected one metadata file, found {names}")
    raw = files[names[0]]
    _, separator, body = raw.partition(b"\n\n")
    if not separator:
        raise RuntimeError(f"{label}: metadata has no body")
    body = body.decode("utf-8")
    message = email.message_from_bytes(raw)
    expected = {
        "Name": project["name"],
        "Version": project["version"],
        "Summary": project["description"],
        "License-Expression": project["license"],
        "Description-Content-Type": "text/markdown",
    }
    for key, value in expected.items():
        if message.get(key) != value:
            raise RuntimeError(f"{label}: {key} is {message.get(key)!r}, expected {value!r}")
    if (message.get("Requires-Python") or "").replace(" ", "") != project[
        "requires-python"
    ].replace(" ", ""):
        raise RuntimeError(f"{label}: wrong Requires-Python")
    if "LICENSE" not in (message.get_all("License-File") or []):
        raise RuntimeError(f"{label}: License-File metadata is missing")
    expected_deps = sorted(re.sub(r"\s+", "", item) for item in project["dependencies"])
    actual_deps = sorted(
        re.sub(r"\s+", "", item) for item in (message.get_all("Requires-Dist") or [])
    )
    if actual_deps != expected_deps:
        raise RuntimeError(f"{label}: Requires-Dist mismatch")
    readme = (ROOT / Path(PACKAGES[package]["project"]).parent / project["readme"]).read_text(
        encoding="utf-8"
    )
    if body.replace("\r\n", "\n").strip() != readme.replace("\r\n", "\n").strip():
        raise RuntimeError(f"{label}: README metadata body differs from source")
    if not wheel:
        return
    scripts = [name for name in files if name.endswith(".dist-info/entry_points.txt")]
    if len(scripts) != 1:
        raise RuntimeError(f"{label}: expected one entry_points.txt")
    entries: dict[str, str] = {}
    section = ""
    for line in files[scripts[0]].decode("utf-8").splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
        elif section == "console_scripts" and "=" in line:
            name, target = line.split("=", 1)
            entries[name.strip()] = target.strip()
    if entries != project.get("scripts", {}):
        raise RuntimeError(f"{label}: console script metadata mismatch")


def _check_archive(package: str, kind: str, path: Path, project: dict) -> None:
    info = PACKAGES[package]
    wheel = kind == "wheel"
    files = (
        _read_wheel(path)
        if wheel
        else _read_sdist(path, f"{info['dist']}-{project['version']}")
    )
    _check_metadata(package, files, project, wheel=wheel)
    project_root = ROOT / Path(info["project"]).parent
    license_bytes = (project_root / "LICENSE").read_bytes()
    readme_bytes = (project_root / project["readme"]).read_bytes()
    inner_prefix = f"{info['dist']}/" if wheel else f"src/{info['dist']}/"

    def packaged(relative: str) -> bytes:
        key = inner_prefix + relative
        if key not in files:
            raise RuntimeError(f"{package} {kind}: missing {key}")
        return files[key]

    if wheel:
        names = [name for name in files if name.endswith(".dist-info/licenses/LICENSE")]
        if len(names) != 1 or files[names[0]] != license_bytes:
            raise RuntimeError(f"{package} wheel: packaged LICENSE differs")
    else:
        if files.get("LICENSE") != license_bytes:
            raise RuntimeError(f"{package} sdist: packaged LICENSE differs")
        if files.get(project["readme"]) != readme_bytes:
            raise RuntimeError(f"{package} sdist: packaged README differs")
        if package == "easley-core" and files.get("build_backend.py") != (
            ROOT / "build_backend.py"
        ).read_bytes():
            raise RuntimeError("easley-core sdist: build_backend.py differs or is missing")
    for relative in info["assets"]:
        if packaged(relative) != (ROOT / info["source"] / relative).read_bytes():
            raise RuntimeError(f"{package} {kind}: packaged asset differs: {relative}")
    if package == "easley-core":
        prefix = f"{inner_prefix}starters/assets/" if wheel else ""
        for asset in (ROOT / "blocks/customers").rglob("*"):
            if (
                not asset.is_file()
                or "__pycache__" in asset.parts
                or asset.suffix in (".pyc", ".pyo")
            ):
                continue
            key = prefix + asset.relative_to(ROOT).as_posix()
            if files.get(key) != asset.read_bytes():
                raise RuntimeError(f"{package} {kind}: missing or changed asset: {key}")


def _find(directory: Path, package: str, version: str, kind: str) -> Path:
    dist = PACKAGES[package]["dist"]
    pattern = f"{dist}-{version}*.whl" if kind == "wheel" else f"{dist}-{version}.tar.gz"
    matches = sorted(directory.glob(pattern))
    if len(matches) != 1:
        raise RuntimeError(f"expected one {package} {kind}, found {matches}")
    return matches[0]


def _install_smoke(uv: str, dist_dir: Path, temporary: Path) -> None:
    version = (ROOT / ".python-version").read_text(encoding="utf-8").strip()
    venv = temporary / "venv"
    work = temporary / "work"
    work.mkdir()
    if venv.resolve().is_relative_to(ROOT):
        raise RuntimeError(f"fresh environment is inside the checkout: {venv}")
    _run([uv, "venv", "--python", version, str(venv)], cwd=work)
    requirements = temporary / "requirements.txt"
    _run([
        uv, "export", "--locked", "--all-packages", "--no-dev",
        "--no-emit-workspace", "--format", "requirements-txt", "--no-header",
        "-o", str(requirements),
    ])
    if "--hash=sha256:" not in requirements.read_text(encoding="utf-8"):
        raise RuntimeError("runtime requirements export has no hashes")
    python = venv / "bin/python"
    _run([
        uv, "pip", "install", "--python", str(python), "--require-hashes",
        "--no-deps", "-r", str(requirements),
    ], cwd=work)
    wheels = [
        _find(dist_dir, package, _project(PACKAGES[package]["project"])["version"], "wheel")
        for package in PACKAGES
    ]
    _run([
        uv, "pip", "install", "--python", str(python), "--no-deps",
        *(str(wheel) for wheel in wheels),
    ], cwd=work)
    _run([uv, "pip", "check", "--python", str(python)], cwd=work)
    _run([
        str(python), "-I", str(ROOT / "scripts/installed_smoke.py"),
        str(work), str(venv),
    ], cwd=work, env={})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uv", default=os.environ.get("UV", "uv"))
    args = parser.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory(prefix="easley-packages-") as name:
            temporary = Path(name)
            dist = temporary / "dist"
            _run([args.uv, "build", "--all-packages", "--out-dir", str(dist)])
            for package, info in PACKAGES.items():
                project = _project(info["project"])
                for kind in ("wheel", "sdist"):
                    path = _find(dist, package, project["version"], kind)
                    _check_archive(package, kind, path, project)
                print(f"check_packages: verified {package} {project['version']}")
            _install_smoke(args.uv, dist, temporary)
            print(
                "check_packages: installed Core and CLI wheels with locked dependencies; "
                "smoke tests passed"
            )
        return 0
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"check_packages: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
