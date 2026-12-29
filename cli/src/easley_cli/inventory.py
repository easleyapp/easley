"""Complete, validated project inventory for deployment."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .errors import InventoryError

MAX_ENTRIES = 50_000
MAX_PATH_LENGTH = 1024
MAX_PATH_SEGMENTS = 32
MAX_IGNORE_BYTES = 64 << 10
MAX_IGNORE_RULES = 256
MAX_SECRET_WINDOW = 2 << 20

KIND_UNSAFE = "unsafe_path"
KIND_SECRET = "secret"
KIND_IGNORE = "ignore"
KIND_LIMIT = "limit"

_SECRET_PATTERNS = [
    ("private key", re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS access key", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS temporary key", re.compile(rb"\bASIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    (
        "GitHub fine-grained token",
        re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    ),
    ("Slack token", re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe live key", re.compile(rb"\bsk_live_[0-9A-Za-z]{16,}\b")),
]

_ENV_EXAMPLES = {".env.example", ".env.sample", ".env.template", ".env.dist"}

# (pattern, directory-only, anchored, label)
_DEFAULT_RULES = [
    (".git", True, False, "default: VCS metadata"),
    (".hg", True, False, "default: VCS metadata"),
    (".svn", True, False, "default: VCS metadata"),
    (".DS_Store", False, False, "default: OS metadata"),
    ("node_modules", True, False, "default: dependency cache"),
    ("__pycache__", True, False, "default: language cache"),
    (".cache", True, False, "default: cache directory"),
    (".pytest_cache", True, False, "default: language cache"),
    (".mypy_cache", True, False, "default: language cache"),
    (".ruff_cache", True, False, "default: language cache"),
    (".turbo", True, False, "default: build cache"),
    (".parcel-cache", True, False, "default: build cache"),
    (".next", True, False, "default: build output cache"),
    (".venv", True, False, "default: local virtual environment"),
    ("venv", True, False, "default: local virtual environment"),
    ("vendor", True, False, "default: dependency cache"),
    (".npm", True, False, "default: dependency cache"),
    (".pnpm-store", True, False, "default: dependency cache"),
    ("Procfile", False, False, "default: platform file"),
    ("app.json", False, False, "default: platform file"),
    ("CHECKS", False, False, "default: platform file"),
    (".buildpacks", True, False, "default: platform file"),
    ("nginx.conf.sigil", False, False, "default: platform file"),
    (".easleyignore", False, False, "default: CLI ignore file"),
    (".easley", True, False, "default: platform state"),
    ("data", True, True, "default: runtime data directory"),
    ("*.db", False, False, "default: local data"),
    ("*.sqlite", False, False, "default: local data"),
    ("*.sqlite3", False, False, "default: local data"),
    ("*.db-journal", False, False, "default: local data"),
    ("*.db-wal", False, False, "default: local data"),
    ("*.db-shm", False, False, "default: local data"),
    ("*.log", False, False, "default: local log"),
]


@dataclass
class Entry:
    path: str
    size: int
    sha256: str
    local: str = field(default="", compare=False)

    def to_mapping(self) -> dict:
        return {"path": self.path, "size": self.size, "sha256": self.sha256}

    @classmethod
    def from_mapping(cls, value: dict, root: str = "") -> "Entry":
        path = str(value.get("path") or "")
        return cls(
            path=path,
            size=int(value.get("size") or 0),
            sha256=str(value.get("sha256") or ""),
            local=os.path.join(root, path) if root else "",
        )


@dataclass
class Exclusion:
    path: str
    rule: str

    def to_mapping(self) -> dict:
        return {"path": self.path, "rule": self.rule}


@dataclass
class Result:
    root: str
    entries: list[Entry] = field(default_factory=list)
    excluded: list[Exclusion] = field(default_factory=list)
    total_bytes: int = 0
    inventory_digest: str = ""


@dataclass
class Limits:
    max_files: int = 0
    max_file_bytes: int = 0
    max_total_bytes: int = 0


@dataclass
class Rule:
    pattern: str
    negate: bool = False
    dir_only: bool = False
    anchored: bool = False
    has_slash: bool = False
    label: str = ""


class Excluder:
    def __init__(self, rules: list[Rule] | None = None):
        self.user = rules or []

    def match(self, rel: str, is_dir: bool) -> tuple[bool, str]:
        rel = rel.lstrip("/")
        if _is_credential_path(rel, directory=is_dir):
            return True, "default: credential directory" if is_dir else "default: credential file"
        excluded = False
        label = ""
        for rule in self.user:
            if _rule_matches(rule, rel, is_dir):
                excluded = not rule.negate
                label = rule.label if excluded else ""
        if is_dir:
            for pattern, dir_only, anchored, default_label in _DEFAULT_RULES:
                if not dir_only:
                    continue
                if _default_matches(pattern, anchored, rel, is_dir):
                    return True, default_label
            return excluded, label
        for pattern, dir_only, anchored, default_label in _DEFAULT_RULES:
            if dir_only:
                continue
            if _default_matches(pattern, anchored, rel, is_dir):
                return True, default_label
        return excluded, label


def _default_matches(pattern: str, anchored: bool, rel: str, is_dir: bool) -> bool:
    rule = Rule(pattern=pattern, anchored=anchored)
    return _rule_matches(rule, rel, is_dir)


def _rule_matches(rule: Rule, rel: str, is_dir: bool) -> bool:
    if rule.dir_only and not is_dir:
        return False
    if rule.anchored:
        return _glob_match(rule.pattern.split("/"), rel.split("/"))
    if not rule.has_slash:
        return fnmatch.fnmatchcase(PurePosixPath(rel).name, rule.pattern)
    pattern = rule.pattern[1:] if rule.pattern.startswith("/") else rule.pattern
    return _glob_match(pattern.split("/"), rel.split("/"))


def _glob_match(pattern: list[str], name: list[str]) -> bool:
    if not pattern:
        return not name
    if pattern[0] == "**":
        if _glob_match(pattern[1:], name):
            return True
        return bool(name) and _glob_match(pattern, name[1:])
    if not name:
        return False
    if not fnmatch.fnmatchcase(name[0], pattern[0]):
        return False
    return _glob_match(pattern[1:], name[1:])


def load_ignore(root: Path) -> Excluder:
    name = root / ".easleyignore"
    try:
        info = name.lstat()
    except FileNotFoundError:
        return Excluder()
    if name.is_symlink():
        raise InventoryError(KIND_UNSAFE, "", ".easleyignore is a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise InventoryError(KIND_UNSAFE, "", ".easleyignore is not a regular file")
    if info.st_size > MAX_IGNORE_BYTES:
        raise InventoryError(
            KIND_UNSAFE,
            "",
            f".easleyignore must be at most {MAX_IGNORE_BYTES} bytes",
        )
    text = name.read_text(encoding="utf-8", errors="replace")
    rules = parse_rules(text)
    if len(rules) > MAX_IGNORE_RULES:
        raise InventoryError(
            KIND_UNSAFE,
            "",
            f".easleyignore must contain at most {MAX_IGNORE_RULES} rules",
        )
    return Excluder(rules)


def parse_rules(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for raw in text.split("\n"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negate = False
        if line.startswith("!"):
            negate = True
            line = line[1:].strip()
            if not line:
                continue
        dir_only = False
        if line.endswith("/"):
            dir_only = True
            line = line[:-1]
        anchored = False
        if line.startswith("/"):
            anchored = True
            line = line[1:]
        if not line or "\x00" in line:
            continue
        rules.append(
            Rule(
                pattern=line,
                negate=negate,
                dir_only=dir_only,
                anchored=anchored,
                has_slash="/" in line,
                label=".easleyignore: " + line,
            )
        )
    return rules


def validate_rel(rel: str) -> None:
    if not rel:
        raise InventoryError(KIND_UNSAFE, "", "empty relative path")
    if len(rel) > MAX_PATH_LENGTH:
        raise InventoryError(KIND_UNSAFE, rel, "path is too long")
    try:
        rel.encode("utf-8")
    except UnicodeEncodeError:
        raise InventoryError(KIND_UNSAFE, rel, "path is not valid UTF-8") from None
    if rel.startswith("/") or rel.endswith("/") or "\\" in rel or ":" in rel:
        raise InventoryError(KIND_UNSAFE, rel, "path is not a portable relative path")
    if len(rel.split("/")) > MAX_PATH_SEGMENTS:
        raise InventoryError(KIND_UNSAFE, rel, "path has too many segments")
    for char in rel:
        if ord(char) < 0x20 or ord(char) == 0x7F:
            raise InventoryError(KIND_UNSAFE, rel, "path contains a control character")
    for part in rel.split("/"):
        if part in {"", ".", ".."}:
            raise InventoryError(KIND_UNSAFE, rel, "path contains an unsafe component")
        if not valid_source_name(part):
            raise InventoryError(
                KIND_UNSAFE,
                rel,
                "path contains a character the server does not accept",
            )
    if str(PurePosixPath(rel)) != rel:
        raise InventoryError(KIND_UNSAFE, rel, "path is not clean")


_SEPARATOR_LOOKALIKES = {
    "\ufffd",
    "\u2044",
    "\u2215",
    "\u29f8",
    "\uff0f",
    "\uff3c",
}


def valid_source_name(segment: str) -> bool:
    if segment in {"", ".", ".."}:
        return False
    for char in segment:
        code = ord(char)
        if code < 0x80:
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


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data


def _is_credential_path(path: str, *, directory: bool = False) -> bool:
    # Keep the independent client's policy in step with the server's ingestion rules.
    parts = path.lower().split("/")
    directories = parts if directory else parts[:-1]
    if {".aws", ".ssh"}.intersection(directories):
        return True
    if directory:
        return False
    name = parts[-1]
    return (
        name in {".env", ".netrc", "credentials.json"}
        or name.endswith((".key", ".p12", ".pfx"))
        or (name.startswith(".env.") and name not in _ENV_EXAMPLES)
        or (
            name.startswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"))
            and not name.endswith(".pub")
        )
        or (name.startswith("service-account") and name.endswith(".json"))
    )


def _match_secrets(data: bytes) -> str:
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(data):
            return name
    return ""


def _probe_secrets(path: Path, size: int) -> str:
    if size <= 0:
        return ""
    head_size = min(size, MAX_SECRET_WINDOW)
    with path.open("rb") as handle:
        head = handle.read(head_size)
        if _is_binary(head):
            return ""
        rule = _match_secrets(head)
        if rule:
            return rule
        if size > MAX_SECRET_WINDOW:
            handle.seek(size - MAX_SECRET_WINDOW)
            tail = handle.read(MAX_SECRET_WINDOW)
            if not _is_binary(tail):
                return _match_secrets(tail)
    return ""


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def scan(root: str | Path) -> Result:
    base = Path(os.path.abspath(root))
    if not base.is_dir():
        raise ValueError(f"project root {base} is not a directory")
    excluder = load_ignore(base)
    result = Result(root=str(base))

    def walk(directory: Path, prefix: str) -> None:
        try:
            children = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as exc:
            raise ValueError(f"read project root: {exc}") from exc
        for child in children:
            rel = f"{prefix}{child.name}"
            validate_rel(rel)
            if child.is_symlink():
                raise InventoryError(KIND_UNSAFE, rel, "symlinks are not supported")
            if child.is_dir(follow_symlinks=False):
                excluded, rule = excluder.match(rel, True)
                if excluded:
                    result.excluded.append(Exclusion(rel + "/", rule))
                    continue
                walk(Path(child.path), rel + "/")
                continue
            if not child.is_file(follow_symlinks=False):
                raise InventoryError(
                    KIND_UNSAFE, rel, "only regular files are supported"
                )
            excluded, rule = excluder.match(rel, False)
            if excluded:
                result.excluded.append(Exclusion(rel, rule))
                continue
            if len(result.entries) + 1 > MAX_ENTRIES:
                raise InventoryError(
                    KIND_LIMIT,
                    "",
                    f"project has more than {MAX_ENTRIES} files",
                )
            info = child.stat(follow_symlinks=False)
            rule_name = _probe_secrets(Path(child.path), info.st_size)
            if rule_name:
                raise InventoryError(
                    KIND_SECRET,
                    rel,
                    f"possible credential ({rule_name}); remove it or exclude"
                    " it in .easleyignore",
                )
            result.entries.append(
                Entry(
                    path=rel,
                    size=info.st_size,
                    sha256=_hash_file(Path(child.path)),
                    local=str(Path(child.path)),
                )
            )
            result.total_bytes += info.st_size

    walk(base, "")
    result.entries.sort(key=lambda entry: entry.path)
    result.inventory_digest = digest(result.entries)
    return result


def digest(entries: list[Entry]) -> str:
    hasher = hashlib.sha256()
    for entry in entries:
        hasher.update(f"{entry.path}\x00{entry.size}\x00{entry.sha256}\n".encode())
    return hasher.hexdigest()


def diff(old: list[Entry], following: list[Entry]) -> str:
    before = {entry.path: entry for entry in old}
    after = {entry.path: entry for entry in following}
    for entry in following:
        previous = before.get(entry.path)
        if previous is None:
            return "added file " + entry.path
        if previous.size != entry.size or previous.sha256 != entry.sha256:
            return "changed file " + entry.path
    for entry in old:
        if entry.path not in after:
            return "removed file " + entry.path
    return ""


def validate_limits(result: Result, limits: Limits) -> None:
    if limits.max_files > 0 and len(result.entries) > limits.max_files:
        raise InventoryError(
            KIND_LIMIT,
            "",
            f"source has {len(result.entries)} files; the server accepts at"
            f" most {limits.max_files}",
        )
    if limits.max_file_bytes > 0:
        for entry in result.entries:
            if entry.size > limits.max_file_bytes:
                raise InventoryError(
                    KIND_LIMIT,
                    entry.path,
                    f"file is {entry.size} bytes; the server accepts at most"
                    f" {limits.max_file_bytes} per file",
                )
    if limits.max_total_bytes > 0 and result.total_bytes > limits.max_total_bytes:
        raise InventoryError(
            KIND_LIMIT,
            "",
            f"source is {result.total_bytes} bytes; the server accepts at most"
            f" {limits.max_total_bytes}",
        )


def require_dockerfile(result: Result) -> None:
    if any(entry.path == "Dockerfile" for entry in result.entries):
        return
    raise ValueError(
        "the project root must contain an editable Dockerfile; easley-cli does"
        " not generate one"
    )
