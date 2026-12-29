"""Build the Core package with generated CSS and bundled block assets."""

from contextlib import chdir
from pathlib import Path
from shutil import copy2, copytree, ignore_patterns
from tempfile import TemporaryDirectory

import uv_build

_CSS = Path("src/easley_core/web/static/app.min.css")
_CORE = Path("src/easley_core")


def _require_css() -> None:
    try:
        present = _CSS.is_file() and bool(_CSS.read_bytes().strip())
    except OSError:
        present = False
    if not present:
        raise SystemExit(
            "error: cannot build Easley server archives: "
            "src/easley_core/web/static/app.min.css is missing or empty; "
            'run "make css" with the standalone Tailwind CSS v4 CLI first'
        )


def get_requires_for_build_wheel(config_settings=None):
    return uv_build.get_requires_for_build_wheel(config_settings)


def get_requires_for_build_sdist(config_settings=None):
    return uv_build.get_requires_for_build_sdist(config_settings)


def get_requires_for_build_editable(config_settings=None):
    return uv_build.get_requires_for_build_editable(config_settings)


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    return uv_build.prepare_metadata_for_build_wheel(
        metadata_directory, config_settings
    )


def prepare_metadata_for_build_editable(metadata_directory, config_settings=None):
    return uv_build.prepare_metadata_for_build_editable(
        metadata_directory, config_settings
    )


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _require_css()
    output = str(Path(wheel_directory).resolve())
    metadata = str(Path(metadata_directory).resolve()) if metadata_directory else None
    with TemporaryDirectory(prefix="easley-core-wheel-") as temporary:
        staging = Path(temporary)
        ignore = ignore_patterns("__pycache__", "*.pyc", "*.pyo")
        copytree(_CORE, staging / _CORE, ignore=ignore)
        for name in ("pyproject.toml", "README.md", "LICENSE"):
            copy2(name, staging / name)
        copytree(
            "blocks/customers",
            staging / _CORE / "starters/assets/blocks/customers",
            ignore=ignore,
        )
        with chdir(staging):
            return uv_build.build_wheel(output, config_settings, metadata)


def build_sdist(sdist_directory, config_settings=None):
    _require_css()
    return uv_build.build_sdist(sdist_directory, config_settings)


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    return uv_build.build_editable(
        wheel_directory, config_settings, metadata_directory
    )
