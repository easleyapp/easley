"""Render an editable links.json page without third-party dependencies."""

from __future__ import annotations

import json
import posixpath
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_TITLE_BYTES = 80
MAX_BIO_BYTES = 280
MAX_LINKS = 30
MAX_LABEL_BYTES = 100
MAX_URL_BYTES = 2 * 1024
MAX_AVATAR_PATH = 255
MAX_AVATAR_FILE_SIZE = 1 << 20

AVATAR_TYPES = {
    ".gif": "image/gif",
    ".jpeg": "image/jpeg",
    ".jpg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "assets"
_TOKEN = re.compile(r"({{.*?}})", re.DOTALL)
_ACTION = re.compile(r"\A{{\s*(.*?)\s*}}\Z", re.DOTALL)
_IF = re.compile(r"\Aif\s+(\S+)\Z")
_RANGE = re.compile(r"\Arange\s+(\S+)\Z")


@dataclass(frozen=True)
class Link:
    label: str
    url: str


@dataclass(frozen=True)
class Config:
    title: str
    bio: str
    avatar: str
    links: tuple[Link, ...]


@dataclass(frozen=True)
class Response:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


class ConfigError(ValueError):
    """Raised when links.json or template.html is not usable."""


def load() -> "Page":
    try:
        links_data = (ROOT / "links.json").read_bytes()
    except OSError as exc:
        raise ConfigError(f"read links.json: {exc}") from exc
    config = parse_config(links_data)

    try:
        template = (ROOT / "template.html").read_text(encoding="utf-8")
        style = (ROOT / "style.css").read_bytes()
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"read page content: {exc}") from exc

    avatar = b""
    avatar_type = ""
    if config.avatar:
        avatar_path = _avatar_path(config.avatar)
        try:
            avatar = avatar_path.read_bytes()
        except OSError as exc:
            raise ConfigError(f"read avatar {config.avatar}: {exc}") from exc
        avatar_type = AVATAR_TYPES[posixpath.splitext(config.avatar)[1].lower()]

    page = render_template(template, config)
    return Page(
        config=config,
        page=page.encode("utf-8"),
        style=style,
        avatar=avatar,
        avatar_type=avatar_type,
    )


def parse_config(data: bytes) -> Config:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("links.json: invalid UTF-8") from exc
    try:
        value = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ConfigError(f"links.json: {exc}") from exc
    if not isinstance(value, dict):
        raise ConfigError("links.json: configuration must be an object")
    _reject_unknown(value, {"title", "bio", "avatar", "links"}, "links.json")

    title = _string(value, "title", "links.json")
    bio = _string(value, "bio", "links.json")
    avatar = _string(value, "avatar", "links.json")
    raw_links = value.get("links")
    if raw_links is None:
        raw_links = []
    if not isinstance(raw_links, list):
        raise ConfigError("links.json: links must be a list")
    if len(raw_links) > MAX_LINKS:
        raise ConfigError(f"links.json: at most {MAX_LINKS} links are allowed")

    title = title.strip()
    bio = bio.strip()
    avatar = avatar.strip()
    _require_bytes(title, "links.json: title", "title", MAX_TITLE_BYTES, required=True)
    _require_bytes(bio, "links.json: bio", "bio", MAX_BIO_BYTES)
    _validate_avatar_path(avatar)

    links: list[Link] = []
    for index, item in enumerate(raw_links, 1):
        if not isinstance(item, dict):
            raise ConfigError(f"links.json: link {index} must be an object")
        _reject_unknown(item, {"label", "url"}, f"links.json: link {index}")
        label = _string(item, "label", f"links.json: link {index}").strip()
        target = _string(item, "url", f"links.json: link {index}").strip()
        _require_bytes(label, f"links.json: link {index} label", "label", MAX_LABEL_BYTES, required=True)
        _validate_link_url(target, index)
        links.append(Link(label=label, url=target))

    return Config(title=title, bio=bio, avatar=avatar, links=tuple(links))


def render_template(template: str, config: Config) -> str:
    tokens = _TOKEN.split(template)
    values: dict[str, Any] = {
        "Title": config.title,
        "Bio": config.bio,
        "Initials": initials(config.title),
        "AvatarURL": "/avatar" if config.avatar else "",
        "Links": [{"Label": link.label, "URL": link.url} for link in config.links],
    }
    rendered, index = _render_block(tokens, 0, values, ())
    if index != len(tokens):
        raise ConfigError(f"template.html: unexpected action {tokens[index]!r}")
    return rendered


def _render_block(
    tokens: list[str], start: int, values: dict[str, Any], stops: tuple[str, ...]
) -> tuple[str, int]:
    out: list[str] = []
    index = start
    while index < len(tokens):
        token = tokens[index]
        if not token.startswith("{{"):
            out.append(token)
            index += 1
            continue
        match = _ACTION.match(token)
        if match is None:
            raise ConfigError(f"template.html: malformed action {token!r}")
        action = match.group(1)
        if action in stops:
            return "".join(out), index
        condition = _IF.match(action)
        if condition:
            true_text, index = _render_block(tokens, index + 1, values, ("else", "end"))
            false_text = ""
            stop = _action_at(tokens, index)
            if stop == "else":
                false_text, index = _render_block(tokens, index + 1, values, ("end",))
                if _action_at(tokens, index) != "end":
                    raise ConfigError("template.html: missing {{end}}")
            elif stop != "end":
                raise ConfigError("template.html: missing {{end}}")
            out.append(true_text if _truthy(_lookup(values, condition.group(1))) else false_text)
            index += 1
            continue
        loop = _RANGE.match(action)
        if loop:
            body_end = _find_end(tokens, index + 1)
            body = tokens[index + 1 : body_end]
            items = _lookup(values, loop.group(1))
            if not items:
                items = ()
            if not isinstance(items, (list, tuple)):
                raise ConfigError(f"template.html: {loop.group(1)} is not a list")
            for item in items:
                item_values = dict(values)
                if isinstance(item, dict):
                    item_values.update(item)
                out.append(_render_block(body, 0, item_values, ("end",))[0])
            index = body_end + 1
            continue
        if action in ("else", "end"):
            raise ConfigError(f"template.html: unexpected {{{{{action}}}}}")
        if action.startswith("."):
            out.append(_escape(_lookup(values, action)))
            index += 1
            continue
        raise ConfigError(f"template.html: unsupported action {{{{ {action} }}}}")
    return "".join(out), index


def _find_end(tokens: list[str], start: int) -> int:
    depth = 0
    for index in range(start, len(tokens)):
        action = _action_at(tokens, index)
        if action is None:
            continue
        if _IF.match(action) or _RANGE.match(action):
            depth += 1
        elif action == "end":
            if depth == 0:
                return index
            depth -= 1
    raise ConfigError("template.html: missing {{end}}")


def _action_at(tokens: list[str], index: int) -> str | None:
    if index >= len(tokens) or not tokens[index].startswith("{{"):
        return None
    match = _ACTION.match(tokens[index])
    return match.group(1) if match else None


def _lookup(values: dict[str, Any], field: str) -> Any:
    name = field[1:] if field.startswith(".") else None
    if not name or "." in name:
        raise ConfigError(f"template.html: unsupported field {field!r}")
    if name not in values:
        raise ConfigError(f"template.html: unknown field {field!r}")
    return values[name]


def _truthy(value: Any) -> bool:
    return bool(value)


def initials(title: str) -> str:
    out: list[str] = []
    for field in title.split():
        if not field:
            continue
        first = field[0]
        category = unicodedata.category(first)
        if not (category.startswith("L") or category == "Nd"):
            continue
        upper = first.upper()
        out.append(upper[0] if upper else first)
        if len(out) == 2:
            break
    return "".join(out) or "?"


def _escape(value: Any) -> str:
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&#34;")
        .replace("'", "&#39;")
    )


def _reject_constant(value: str) -> Any:
    raise ValueError(f"invalid JSON constant {value}")


def _reject_unknown(value: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown field {unknown[0]!r}")


def _string(value: dict[str, Any], key: str, where: str) -> str:
    item = value.get(key, "")
    if item is None:
        return ""
    if not isinstance(item, str):
        raise ConfigError(f"{where}: {key} must be a string")
    return item


def _require_bytes(
    value: str, where: str, name: str, maximum: int, *, required: bool = False
) -> None:
    if required and not value:
        raise ConfigError(f"{where}: {name} is required")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise ConfigError(f"{where}: {name} is not valid UTF-8") from None
    if size > maximum:
        raise ConfigError(f"{where}: {name} exceeds {maximum} bytes")


def _validate_avatar_path(name: str) -> None:
    if not name:
        return
    try:
        size = len(name.encode("utf-8"))
    except UnicodeEncodeError:
        raise ConfigError("links.json: avatar path is not valid UTF-8") from None
    if size > MAX_AVATAR_PATH:
        raise ConfigError(f"links.json: avatar path exceeds {MAX_AVATAR_PATH} bytes")
    if name.startswith("/") or posixpath.normpath(name) != name or name == ".":
        raise ConfigError("links.json: avatar must be a relative path under assets/")
    if any(mark in name for mark in "\\?#"):
        raise ConfigError("links.json: avatar must be a plain relative path under assets/")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in name):
        raise ConfigError("links.json: avatar must be a plain relative path under assets/")
    if any(segment in ("", ".", "..") for segment in name.split("/")):
        raise ConfigError("links.json: avatar must be a relative path under assets/")
    if posixpath.splitext(name)[1].lower() not in AVATAR_TYPES:
        raise ConfigError("links.json: avatar must be a PNG, JPEG, GIF or WebP image under assets/")
    if not _avatar_path(name).is_file():
        raise ConfigError(f"links.json: avatar {name} is not a file under assets/")
    size = _avatar_path(name).stat().st_size
    if size == 0 or size > MAX_AVATAR_FILE_SIZE:
        raise ConfigError(
            f"links.json: avatar {name} must be between 1 byte and {MAX_AVATAR_FILE_SIZE} bytes"
        )


def _avatar_path(name: str) -> Path:
    root = ASSETS.resolve()
    try:
        candidate = (ASSETS / name).resolve()
    except (OSError, ValueError):
        raise ConfigError("links.json: avatar must be a relative path under assets/") from None
    if candidate != root and root not in candidate.parents:
        raise ConfigError("links.json: avatar must stay under assets/")
    return candidate


def _validate_link_url(raw: str, index: int) -> None:
    if not raw:
        raise ConfigError(f"links.json: link {index}: URL is required")
    try:
        size = len(raw.encode("utf-8"))
    except UnicodeEncodeError:
        raise ConfigError(f"links.json: link {index}: URL is not valid UTF-8") from None
    if size > MAX_URL_BYTES:
        raise ConfigError(f"links.json: link {index}: URL exceeds {MAX_URL_BYTES} bytes")
    if any(character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F for character in raw):
        raise ConfigError(f"links.json: link {index}: URL contains whitespace or control characters")
    if "\\" in raw:
        raise ConfigError(f"links.json: link {index}: URL contains a backslash")
    if re.search(r"%(?![0-9A-Fa-f]{2})", raw):
        raise ConfigError(f"links.json: link {index}: URL is malformed")
    if raw.startswith("//"):
        raise ConfigError(
            f"links.json: link {index}: URL must be absolute HTTP or HTTPS, not protocol-relative"
        )
    try:
        parsed = urlsplit(raw)
        hostname = parsed.hostname
        parsed.port
    except ValueError:
        raise ConfigError(f"links.json: link {index}: URL is malformed") from None
    if parsed.scheme.lower() not in ("http", "https"):
        raise ConfigError(f"links.json: link {index}: URL must use HTTP or HTTPS")
    if not parsed.netloc or not hostname:
        raise ConfigError(f"links.json: link {index}: URL must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"links.json: link {index}: URL must not include a username or password")


class Page:
    def __init__(
        self,
        *,
        config: Config,
        page: bytes,
        style: bytes,
        avatar: bytes,
        avatar_type: str,
    ) -> None:
        self.config = config
        self.page = page
        self.style = style
        self.avatar = avatar
        self.avatar_type = avatar_type

    def respond(self, method: str, raw_path: str) -> tuple[int, tuple[tuple[str, str], ...], bytes]:
        try:
            path = urlsplit(raw_path).path
        except ValueError:
            return _not_found()
        known = path in ("/", "/style.css", "/healthz")
        if self.config.avatar:
            known = known or path == "/avatar"
        if method not in ("GET", "HEAD"):
            if known:
                return (
                    405,
                    (
                        ("Content-Type", "text/plain; charset=utf-8"),
                        ("Allow", "GET, HEAD"),
                        ("X-Content-Type-Options", "nosniff"),
                    ),
                    b"Method Not Allowed\n",
                )
            return _not_found()
        if path == "/healthz":
            return 200, (("Content-Type", "text/plain; charset=utf-8"),), b"ok"
        if path == "/":
            return _content("text/html; charset=utf-8", self.page)
        if path == "/style.css":
            return _content("text/css; charset=utf-8", self.style)
        if path == "/avatar" and self.config.avatar:
            return _content(self.avatar_type, self.avatar)
        return _not_found()


def _content(content_type: str, body: bytes) -> tuple[int, tuple[tuple[str, str], ...], bytes]:
    return (
        200,
        (
            ("Content-Type", content_type),
            ("Cache-Control", "private, no-cache"),
            ("X-Content-Type-Options", "nosniff"),
        ),
        body,
    )


def _not_found() -> tuple[int, tuple[tuple[str, str], ...], bytes]:
    return (
        404,
        (
            ("Content-Type", "text/plain; charset=utf-8"),
            ("X-Content-Type-Options", "nosniff"),
        ),
        b"404 page not found\n",
    )
