"""Byte-oriented build-context validation with stable content digests."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .manifest import MANIFEST_NAME, Manifest, ManifestError, parse as parse_manifest

MAX_FILES = 5000
MAX_FILE_BYTES = 2 << 20
MAX_TOTAL_BYTES = 16 << 20
MAX_REQUEST_BODY = 24 << 20

MAX_PATH_SEGMENTS = 32

DOCKERFILE_PATH = "Dockerfile"
DOCKERIGNORE_PATH = ".dockerignore"

_NAME = re.compile(r"^[a-z0-9-]{3,30}$")
_BINARY_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff2")
_EXCLUDED_DIRS = frozenset(
    {".git", "node_modules", ".cache", "__pycache__", ".venv", "vendor"}
)
_EXCLUDED_FILES = frozenset({".env", ".DS_Store"})
_EXCLUDED_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".log")
_CREDENTIAL_DIRS = frozenset({".aws", ".ssh"})
_CREDENTIAL_FILES = frozenset({".env", ".netrc", "credentials.json"})
_CREDENTIAL_SUFFIXES = (".key", ".p12", ".pfx")
_ENV_EXAMPLES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})
_SSH_PRIVATE_NAMES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
_PRIVATE_KEY_HEADER = re.compile(rb"(?m)^[ \t]*-----BEGIN [A-Z ]*PRIVATE KEY-----")
_KEY_PROBE_BYTES = 64 * 1024
_PROVIDER_MANAGED = frozenset({"Procfile", "app.json", "CHECKS"})
_SEPARATOR_LOOKALIKES = frozenset(
    {"\ufffd", "\u2044", "\u2215", "\u29f8", "\uff0f", "\uff3c"}
)


def is_credential_path(path: str, *, directory: bool = False) -> bool:
    """Identify local credential paths without excluding public PEM or SSH keys."""
    parts = path.lower().split("/")
    directories = parts if directory else parts[:-1]
    if _CREDENTIAL_DIRS.intersection(directories):
        return True
    if directory:
        return False
    name = parts[-1]
    return (
        name in _CREDENTIAL_FILES
        or name.endswith(_CREDENTIAL_SUFFIXES)
        or (name.startswith(".env.") and name not in _ENV_EXAMPLES)
        or (name.startswith(_SSH_PRIVATE_NAMES) and not name.endswith(".pub"))
        or (name.startswith("service-account") and name.endswith(".json"))
    )


def has_private_key_header(content: bytes) -> bool:
    """Check bounded text windows for an armored private key header."""
    if len(content) <= 2 * _KEY_PROBE_BYTES:
        return _PRIVATE_KEY_HEADER.search(content) is not None
    return (
        _PRIVATE_KEY_HEADER.search(content[:_KEY_PROBE_BYTES]) is not None
        or _PRIVATE_KEY_HEADER.search(content, len(content) - _KEY_PROBE_BYTES) is not None
    )


class SourceError(ValueError):
    """One or more path-scoped source validation failures."""

    def __init__(self, issues: Iterable["ValidationIssue"]) -> None:
        self.issues = tuple(issues)
        super().__init__("\n".join(issue.message for issue in self.issues))


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """Safe, path-scoped source diagnostic."""

    path: str
    message: str


@dataclass(frozen=True, slots=True)
class Input:
    """Raw submission file whose content is UTF-8 text or base64 bytes."""

    path: str
    content: str
    encoding: str


@dataclass(frozen=True, slots=True)
class RawFile:
    """One file with exact decoded bytes."""

    path: str
    content: bytes


@dataclass(frozen=True, slots=True)
class File:
    """One validated source file; ``binary`` marks static assets read back as base64."""

    path: str
    content: bytes
    binary: bool = False


@dataclass(frozen=True, slots=True)
class ValidatedSource:
    """Reusable validation result: exact files, decoded total, manifest and digest."""

    files: tuple[File, ...]
    total_bytes: int
    manifest: Manifest
    digest: str


def valid_name(name: str) -> bool:
    """Report whether ``name`` is a valid application name."""
    return _NAME.fullmatch(name) is not None


def is_binary_path(path: str) -> bool:
    """Report whether ``path`` has a static binary asset extension."""
    return path.lower().endswith(_BINARY_EXTENSIONS)


def _classify_path(message: str) -> str:
    for field in (
        "runtime.port",
        "runtime.healthPath",
        "secrets",
        "outboundHosts",
        MANIFEST_NAME,
        DOCKERFILE_PATH,
        DOCKERIGNORE_PATH,
        "app.json",
        "CHECKS",
    ):
        if field in message:
            return field
    return "source"


def _issues(messages: Iterable[str]) -> list[ValidationIssue]:
    return [
        ValidationIssue(path=_classify_path(message), message=message)
        for message in messages
    ]


def validation_issues(error: BaseException | None) -> list[ValidationIssue]:
    """Flatten a validation failure into bounded issues for safe classification."""
    if error is None:
        return []
    if isinstance(error, SourceError):
        return list(error.issues)
    return _issues([str(error)])


def digest_files(files: Iterable[File]) -> str:
    """Return the SHA-256 digest of sorted path and content pairs."""
    ordered = sorted(files, key=lambda item: item.path)
    digest = hashlib.sha256()
    for item in ordered:
        _write_file_digest(digest, item.path, item.content)
    return digest.hexdigest()


def _write_file_digest(digest: "hashlib._Hash", path: str, content: bytes) -> None:
    # Length framing prevents embedded NUL bytes from looking like boundaries.
    encoded_path = path.encode("utf-8")
    digest.update(struct.pack(">Q", len(encoded_path)))
    digest.update(encoded_path)
    digest.update(struct.pack(">Q", len(content)))
    digest.update(content)


def _valid_source_name(segment: str) -> bool:
    """Apply the hosting submission grammar; native Git history is looser."""
    if segment == "" or segment == "." or segment == "..":
        return False
    for char in segment:
        if ord(char) < 0x80:
            if (
                char in "._-"
                or "0" <= char <= "9"
                or "A" <= char <= "Z"
                or "a" <= char <= "z"
            ):
                continue
            return False
        if char in _SEPARATOR_LOOKALIKES or not char.isprintable():
            return False
    return True


def _validate_path(path: str) -> str | None:
    if path == "":
        return "Empty file path."
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        return "Invalid file path: a path is not valid UTF-8."
    # Check each segment as submitted so absolute, empty and dot paths fail.
    segments = path.split("/")
    if len(segments) > MAX_PATH_SEGMENTS:
        return f"Invalid file path: {path}."
    for segment in segments:
        if not _valid_source_name(segment):
            return f"Invalid file path: {path}."
    return None


def _decode_content(path: str, content: str, encoding: str) -> bytes:
    if encoding == "utf8":
        try:
            return content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise SourceError(_issues([f"File is not valid UTF-8: {path}."])) from exc
    if encoding == "base64":
        # Base64 decoding ignores CR and LF characters.
        compact = content.replace("\r", "").replace("\n", "")
        try:
            return base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SourceError(
                _issues([f"Invalid base64 content: {path}."])
            ) from exc
    raise SourceError(
        _issues([f"Invalid encoding for {path}: use utf8 or base64."])
    )


def validate_files(inputs: Sequence[Input]) -> ValidatedSource:
    """Decode a complete inventory and validate the exact bytes."""
    errors: list[ValidationIssue] = []
    if len(inputs) > MAX_FILES:
        errors.extend(_issues([_too_many_files(len(inputs))]))
        raise SourceError(errors)

    decoded: list[RawFile] = []
    for item in inputs:
        if _validate_path(item.path) is None and is_credential_path(item.path):
            errors.append(ValidationIssue(item.path, "Credential files cannot be submitted."))
            continue
        if item.path in (DOCKERFILE_PATH, DOCKERIGNORE_PATH) and item.encoding != "utf8":
            errors.extend(
                _issues([f"{item.path} must be submitted as UTF-8 text."])
            )
            continue
        try:
            content = _decode_content(item.path, item.content, item.encoding)
        except SourceError as exc:
            errors.extend(exc.issues)
            continue
        if has_private_key_header(content):
            errors.append(ValidationIssue(item.path, "Private key files cannot be submitted."))
            continue
        decoded.append(RawFile(path=item.path, content=content))

    try:
        validated = validate_bytes(decoded)
    except SourceError as exc:
        errors.extend(exc.issues)
        if errors:
            raise SourceError(errors) from exc
        raise
    if errors:
        raise SourceError(errors)
    return validated


def validate_bytes(files: Sequence[RawFile]) -> ValidatedSource:
    """Validate a complete submission and return its exact inventory and digest."""
    if not files:
        raise SourceError(_issues([_missing_dockerfile()]))
    if len(files) > MAX_FILES:
        raise SourceError(_issues([_too_many_files(len(files))]))

    seen: set[str] = set()
    validated: list[File] = []
    total = 0
    errors: list[str] = []

    for item in files:
        path_error = _validate_path(item.path)
        if path_error:
            errors.append(path_error)
            continue
        canonical = item.path
        if canonical in seen:
            errors.append(f"Duplicate file path: {canonical}.")
            continue
        seen.add(canonical)

        if _is_excluded(canonical):
            errors.append(
                f"Path is not allowed in a project submission: {canonical}."
            )
            continue
        managed = _provider_managed_path(canonical)
        if managed is not None:
            errors.append(_provider_managed_error(managed))
            continue
        if canonical in (DOCKERFILE_PATH, DOCKERIGNORE_PATH):
            try:
                text = item.content.decode("utf-8")
            except UnicodeDecodeError:
                errors.append(f"{canonical} must be submitted as UTF-8 text.")
                continue
            if canonical == DOCKERFILE_PATH and not text.strip():
                errors.append("The Dockerfile must not be empty.")
                continue
        if len(item.content) > MAX_FILE_BYTES:
            errors.append(
                f"File too large: {canonical}, limit is {MAX_FILE_BYTES} bytes."
            )
            continue
        total += len(item.content)
        if total > MAX_TOTAL_BYTES:
            raise SourceError(
                _issues([f"Total size exceeds the limit of {MAX_TOTAL_BYTES} bytes."])
            )
        validated.append(
            File(
                path=canonical,
                content=item.content,
                binary=is_binary_path(canonical),
            )
        )

    if DOCKERFILE_PATH not in seen:
        errors.append(_missing_dockerfile())

    manifest = Manifest()
    manifest_file = next(
        (item for item in validated if item.path == MANIFEST_NAME), None
    )
    if manifest_file is not None:
        try:
            manifest = parse_manifest(manifest_file.content)
        except ManifestError as exc:
            errors.append(f"Invalid {MANIFEST_NAME}: {exc}")

    conflict = _check_conflicts(seen)
    if conflict:
        errors.append(conflict)

    if errors:
        raise SourceError(_issues(errors))
    validated.sort(key=lambda item: item.path)
    return ValidatedSource(
        files=tuple(validated),
        total_bytes=total,
        manifest=manifest,
        digest=digest_files(validated),
    )


def _missing_dockerfile() -> str:
    return "A project must include a Dockerfile at its root."


def _too_many_files(count: int) -> str:
    return f"Too many files: {count}, limit is {MAX_FILES}."


def _provider_managed_path(path: str) -> str | None:
    if path in _PROVIDER_MANAGED:
        return path
    for name in _PROVIDER_MANAGED:
        if path.startswith(name + "/"):
            return name
    return None


def _provider_managed_error(name: str) -> str:
    return (
        "Deployment files managed by Easley cannot be submitted: "
        f"{name}. Submit your own Dockerfile and application files."
    )


def _is_excluded(path: str) -> bool:
    segments = path.split("/")
    if segments[0] == "data" and len(segments) > 1:
        return True
    for segment in segments[:-1]:
        if segment in _EXCLUDED_DIRS:
            return True
    base = segments[-1]
    if base in _EXCLUDED_FILES:
        return True
    return any(base.endswith(suffix) for suffix in _EXCLUDED_SUFFIXES)


def _check_conflicts(seen: set[str]) -> str | None:
    conflicts: list[str] = []
    for path in sorted(seen):
        segments = path.split("/")
        for index in range(1, len(segments)):
            parent = "/".join(segments[:index])
            if parent in seen:
                conflicts.append(
                    f"File and directory conflict: {parent} and {path}."
                )
    return "\n".join(conflicts) if conflicts else None


def file_by_path(files: Iterable[File], path: str) -> File | None:
    """Return the validated file with ``path``, or ``None``."""
    for item in files:
        if item.path == path:
            return item
    return None
