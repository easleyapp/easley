"""Parsing and validation of the optional ``easley.json`` manifest."""

from __future__ import annotations

import ipaddress
import json
import posixpath
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

MANIFEST_NAME = "easley.json"
MAX_MANIFEST_SIZE = 64 << 10
MAX_SECRETS = 32
MAX_OUTBOUND = 32
MAX_HEALTH_BYTES = 256

_SECRET = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")

RESERVED_SECRET_NAMES = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "SHELL",
        "HOSTNAME",
        "PORT",
        "DATA_DIR",
        "TMPDIR",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "APP_PORT",
        "DOKKU_APP_NAME",
        "EASLEY_APP_ID",
    }
)

_TOP_LEVEL_FIELDS = frozenset({"runtime", "secrets", "outboundHosts"})
_RUNTIME_FIELDS = frozenset({"port", "healthPath"})


class ManifestError(ValueError):
    """The manifest is malformed or declares unsupported settings."""


@dataclass(slots=True)
class Runtime:
    """Declared container port and health path; zero values use platform defaults."""

    port: int = 0
    health_path: str = ""


@dataclass(slots=True)
class Manifest:
    """Optional runtime declaration embedded in app source."""

    runtime: Runtime = field(default_factory=Runtime)
    secrets: list[str] = field(default_factory=list)
    outbound_hosts: list[str] = field(default_factory=list)


def _reject_constant(value: str) -> None:
    raise ManifestError(f"parse manifest: invalid JSON constant {value}")


def _reject_float(value: str) -> None:
    raise ManifestError(f"parse manifest: unsupported number {value}")


def _check_fields(
    value: dict[str, object], allowed: frozenset[str], label: str
) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ManifestError(
            f"parse manifest: unknown field {unknown[0]} in {label}"
        )


def _object(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ManifestError(f"parse manifest: {label} must be a JSON object")
    return value


def _string_list(value: object, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ManifestError(f"parse manifest: {label} must be a JSON array")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ManifestError(
                f"parse manifest: {label} entries must be JSON strings"
            )
        out.append(item)
    return out


def parse(data: bytes | str) -> Manifest:
    """Decode a manifest, rejecting unknown fields, trailing content and bad types."""
    if isinstance(data, str):
        raw = data.encode("utf-8", "surrogatepass")
    else:
        raw = bytes(data)
    if len(raw) > MAX_MANIFEST_SIZE:
        raise ManifestError(f"manifest exceeds {MAX_MANIFEST_SIZE} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError("manifest must contain a JSON object") from exc
    # Unescaped ASCII record separators are invalid JSON even at the edges.
    if any(separator in text for separator in "\x1c\x1d\x1e\x1f"):
        raise ManifestError("manifest must contain a JSON object")
    text = text.strip()
    if not text or text[0] != "{":
        raise ManifestError("manifest must contain a JSON object")
    try:
        value = json.loads(
            text,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except ManifestError:
        raise
    except json.JSONDecodeError as exc:
        raise ManifestError(f"parse manifest: {exc.msg}") from exc
    document = _object(value, "manifest")
    _check_fields(document, _TOP_LEVEL_FIELDS, "manifest")

    runtime_value = document.get("runtime")
    runtime = Runtime()
    if runtime_value is not None:
        runtime_object = _object(runtime_value, "runtime")
        _check_fields(runtime_object, _RUNTIME_FIELDS, "runtime")
        port_value = runtime_object.get("port")
        if port_value is not None:
            if isinstance(port_value, bool) or not isinstance(port_value, int):
                raise ManifestError(
                    "parse manifest: runtime.port must be an integer"
                )
            runtime.port = port_value
        health_value = runtime_object.get("healthPath")
        if health_value is not None:
            if not isinstance(health_value, str):
                raise ManifestError(
                    "parse manifest: runtime.healthPath must be a string"
                )
            runtime.health_path = health_value

    manifest = Manifest(
        runtime=runtime,
        secrets=_string_list(document.get("secrets"), "secrets"),
        outbound_hosts=_string_list(
            document.get("outboundHosts"), "outboundHosts"
        ),
    )
    validate(manifest)
    return manifest


def load(file_path: str | Path) -> Manifest:
    """Read and parse the manifest at ``file_path``."""
    try:
        data = Path(file_path).read_bytes()
    except OSError as exc:
        raise ManifestError(f"read manifest: {exc}") from exc
    return parse(data)


def load_manifest(directory: str | Path) -> Manifest:
    """Read ``easley.json`` from an existing source directory."""
    return load(Path(directory) / MANIFEST_NAME)


def validate(manifest: Manifest) -> None:
    """Reject a manifest that does not satisfy the supported contract."""
    errors: list[str] = []
    if manifest.runtime.port < 0 or manifest.runtime.port > 65535:
        errors.append(
            "runtime.port must be between 0 and 65535, "
            f"got {manifest.runtime.port}"
        )
    path_error = _health_path_error(manifest.runtime.health_path)
    if path_error:
        errors.append(path_error)
    errors.extend(_secrets_errors(manifest.secrets))
    errors.extend(_outbound_errors(manifest.outbound_hosts))
    if errors:
        raise ManifestError("\n".join(errors))


def _quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _health_path_error(value: str) -> str | None:
    if value == "":
        return None
    try:
        length = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        return f"invalid runtime.healthPath {_quote(value)}"
    if (
        length > MAX_HEALTH_BYTES
        or not value.startswith("/")
        or value.startswith("//")
        or "\\" in value
        or "?" in value
        or "#" in value
        or posixpath.normpath(value) != value
        or any(char.isspace() or unicodedata.category(char) == "Cc" for char in value)
    ):
        return f"invalid runtime.healthPath {_quote(value)}"
    return None


def _secrets_errors(secrets: list[str]) -> list[str]:
    if len(secrets) > MAX_SECRETS:
        return [f"too many secrets (max {MAX_SECRETS})"]
    errors: list[str] = []
    seen: set[str] = set()
    for name in secrets:
        error = secret_name_error(name)
        if error:
            errors.append(error)
        if name in seen:
            errors.append(f"duplicate secrets name {_quote(name)}")
        seen.add(name)
    return errors


def secret_name_error(name: str) -> str | None:
    """Return why ``name`` is not a usable secret declaration, if it is not."""
    if not _SECRET.fullmatch(name):
        return f"invalid secrets name {_quote(name)}"
    if name in RESERVED_SECRET_NAMES:
        return f"secrets name {_quote(name)} is reserved"
    return None


def validate_secret_name(name: str) -> None:
    """Raise ``ManifestError`` unless ``name`` is a usable secret declaration."""
    error = secret_name_error(name)
    if error:
        raise ManifestError(error)


def _outbound_errors(hosts: list[str]) -> list[str]:
    if len(hosts) > MAX_OUTBOUND:
        return [f"too many outbound hosts (max {MAX_OUTBOUND})"]
    errors: list[str] = []
    seen: set[str] = set()
    for host in hosts:
        if not is_valid_host(host):
            errors.append(f"invalid outboundHosts host {_quote(host)}")
        if host in seen:
            errors.append(f"duplicate outboundHosts host {_quote(host)}")
        seen.add(host)
    return errors


def is_valid_host(host: str) -> bool:
    """Report whether a lower-case public hostname is a valid outbound declaration."""
    if host == "" or len(host) > 253 or host.lower() != host:
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if label == "" or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if any(
            (char < "a" or char > "z")
            and (char < "0" or char > "9")
            and char != "-"
            for char in label
        ):
            return False
    return True
