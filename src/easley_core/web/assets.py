"""Serve the templates' shared static assets.

The generated stylesheet is not committed. Build it with the standalone
Tailwind CLI before packaging, as described in ``styles/tailwind.css``.
"""

import hashlib
import mimetypes
from functools import cache
from importlib.resources import files

_VERSIONED_ASSETS = (
    "app.min.css",
    "theme.js",
    "htmx.min.js",
    "domain-progress.js",
    "home-scroll.js",
    "form-controls.js",
)


def asset(name: str) -> tuple[bytes, str] | None:
    """Return one public asset and its content type, or ``None`` if unknown.

    ``name`` is a path below ``static/``. Parent traversal is rejected before
    the filesystem is touched.
    """
    if not name or name.startswith("/") or "\\" in name:
        return None
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    path = files(__package__).joinpath("static", *parts)
    try:
        data = path.read_bytes()
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
        return None
    content_type = mimetypes.guess_type(parts[-1])[0]
    if content_type is None:
        content_type = "application/octet-stream"
    return data, content_type


@cache
def asset_version() -> str:
    """Identify the stylesheet and shared scripts for cache busting."""
    digest = hashlib.sha256()
    for name in _VERSIONED_ASSETS:
        found = asset(name)
        if found is not None:
            digest.update(found[0])
    return digest.hexdigest()[:16]
