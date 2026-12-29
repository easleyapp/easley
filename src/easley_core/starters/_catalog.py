"""Maintained starter files and versioned block resources.

The emitted trees are ordinary editable source with small Python runtimes.
"""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path, PurePosixPath

SelectionPython = "python"
SelectionCustomers = "customers"
SelectionSocialLinks = "social-links"

Manifest = '{"runtime":{"port":5000,"healthPath":"/healthz"},"secrets":["SOURCE_API_KEY"]}'
WEB_MANIFEST = '{"runtime":{"port":5000,"healthPath":"/healthz"}}'

CustomersVersion = "1.2.0"
_SELECTIONS = (
    SelectionPython,
    SelectionCustomers,
    SelectionSocialLinks,
)
DEFAULT_SELECTION = SelectionPython

_ASSETS = Path(__file__).resolve().with_name("assets")
_SHARED = _ASSETS / "_shared"
_BLOCKS = _ASSETS / "blocks"
if not _BLOCKS.is_dir() and _ASSETS.parents[2].name == "src":
    # Editable installs use the checkout. Wheels bundle the same files.
    _BLOCKS = _ASSETS.parents[3] / "blocks"


class StarterError(ValueError):
    """Base class for an unusable starter selection or block release."""


class UnknownSelection(StarterError):
    """Raised when a starter selection is not maintained."""


class UnknownBlockVersion(StarterError):
    """Raised when a block version is not available."""


class UnknownBlockPath(StarterError):
    """Raised when a block release does not contain the requested path."""


def selections() -> list[str]:
    """Return the supported selections in display order."""
    return list(_SELECTIONS)


def supported(selection: str) -> bool:
    """Report whether ``selection`` names a maintained starter."""
    return selection in _SELECTIONS


def files(selection: str | None = None) -> dict[str, bytes]:
    """Return the editable files for the default starter."""
    return files_for(selection or DEFAULT_SELECTION)


def files_for(selection: str | None = None) -> dict[str, bytes]:
    """Return editable source files, including the root Dockerfile and manifest.

    An empty selection uses the Python starter. Every returned file is ordinary
    source the caller may edit or replace.
    """
    selection = selection or DEFAULT_SELECTION
    if selection == SelectionPython:
        out = _tree(_ASSETS / "python")
        manifest = Manifest
        dockerfile = "Dockerfile.python"
    elif selection == SelectionCustomers:
        out = _customers_starter()
        manifest = WEB_MANIFEST
        dockerfile = "Dockerfile.static"
    elif selection == SelectionSocialLinks:
        out = _tree(_ASSETS / "social-links")
        out["cmd/app/main.py"] = _shared("social_main.py")
        manifest = WEB_MANIFEST
        dockerfile = "Dockerfile.static"
    else:
        raise UnknownSelection(f"unknown starter selection {selection!r}")
    out["Dockerfile"] = _shared(dockerfile)
    out["easley.json"] = (manifest + "\n").encode("utf-8")
    return out


def customers_versions() -> list[str]:
    """Return the available Customers versions in display order."""
    return [CustomersVersion]


def customers_files(version: str) -> dict[str, bytes]:
    """Return Customers files and generate their manifest."""
    if version != CustomersVersion:
        raise UnknownBlockVersion(f"unknown Customers release {version!r}")
    files = _tree(_BLOCKS / "customers" / version)
    manifest = {
        "block": "customers", "version": version,
        "files": [
            {"path": path, "size": len(content), "sha256": sha256(content).hexdigest()}
            for path, content in sorted(files.items())
        ],
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    return files


def block_file(version: str, path: str) -> bytes:
    """Return one file from a versioned Customers release."""
    normalized = _release_path(path)
    files = customers_files(version)
    try:
        return files[normalized]
    except KeyError:
        raise UnknownBlockPath(
            f"Customers release {version!r} has no file {normalized!r}"
        ) from None


def block_manifest(version: str) -> dict[str, object]:
    """Return the generated manifest for a Customers release."""
    raw = block_file(version, "manifest.json")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StarterError(f"Customers release {version!r} has an invalid manifest") from exc
    if not isinstance(value, dict):
        raise StarterError(f"Customers release {version!r} has an invalid manifest")
    return value


def _customers_starter() -> dict[str, bytes]:
    release = customers_files(CustomersVersion)
    files = {
        "README.md": release["README.md"],
        "LICENSE": (_ASSETS / "python" / "LICENSE").read_bytes(),
        "licenses/customers.txt": release["LICENSE.txt"],
        "cmd/app/main.py": _shared("static_main.py"),
        "cmd/app/static/index.html": (
            b'<!doctype html><html lang="en"><meta charset="utf-8">\n'
            b'<meta http-equiv="refresh" content="0; url=customers/">\n'
            b'<title>Customers</title><a href="customers/">Open Customers</a></html>\n'
        ),
        "cmd/app/static/workspace-api.js": release["workspace-api.js"],
    }
    files.update({
        "cmd/app/static/" + path: content
        for path, content in release.items() if path.startswith("customers/")
    })
    return files


def _release_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise UnknownBlockPath("block path must be a non-empty string")
    candidate = PurePosixPath(path)
    if candidate.is_absolute() or any(part in ("", ".", "..") for part in candidate.parts):
        raise UnknownBlockPath(f"invalid block path {path!r}")
    return candidate.as_posix()


def _shared(name: str) -> bytes:
    return (_SHARED / name).read_bytes()


def _tree(root: Path) -> dict[str, bytes]:
    if not root.is_dir():
        raise StarterError(f"asset directory is missing: {root.name}")
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }
