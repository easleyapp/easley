"""OAuth redirect URI and client display rules.

Callbacks are HTTPS URLs, or plain HTTP on a literal loopback host. Registered
loopback callbacks may vary their port; every other callback must match exactly.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

MAX_REDIRECT_URI_LEN = 2048
MAX_REDIRECT_URIS = 10


def valid_url_text(raw: str) -> bool:
    """Report whether a URL string avoids characters parsers may reinterpret."""
    return "\\" not in raw and all(
        ord(char) > 0x20 and ord(char) != 0x7F for char in raw
    )


def has_dot_segment(path: str) -> bool:
    """Report whether a path contains a single-dot or double-dot component."""
    return any(segment in (".", "..") for segment in path.split("/"))


def _authority(raw: str) -> tuple[str, str | None] | None:
    """Return the host and explicit port from a URL authority, or None."""
    if not raw:
        return None
    if "[" in raw:
        end = raw.find("]")
        if end < 0 or "[" in raw[end + 1 :] or "]" in raw[end + 1 :]:
            return None
        inner = raw[1:end]
        rest = raw[end + 1 :]
        if rest and not rest.startswith(":"):
            return None
        if rest == ":":
            return None
        try:
            address = ipaddress.ip_address(inner)
        except ValueError:
            return None
        if not isinstance(address, ipaddress.IPv6Address):
            return None
        if address.ipv4_mapped is not None or address.scope_id is not None:
            return None
        return inner, rest[1:] if rest else None
    if "[" in raw or "]" in raw:
        return None
    if ":" in raw:
        host, _, port = raw.rpartition(":")
        if ":" in host or not port:
            return None
        return host, port
    return raw, None


def validate_url_authority(netloc: str) -> bool:
    """Validate an authority's host and optional numeric port."""
    authority = _authority(netloc)
    if authority is None:
        return False
    host, port = authority
    if not host:
        return False
    if port is not None:
        if not port.isascii() or not port.isdigit():
            return False
        if not 1 <= int(port) <= 65535:
            return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return validate_redirect_host(host)
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return True
        return address.scope_id is None
    return True


def validate_redirect_host(host: str) -> bool:
    """Reject malformed and non-routable host authorities without DNS lookups."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if getattr(address, "scope_id", None) is not None:
            return False
        return not address.is_unspecified and not address.is_multicast
    host = host.lower()
    if not host or len(host) > 253 or host.endswith("."):
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if any(
            character not in "abcdefghijklmnopqrstuvwxyz0123456789-"
            for character in label
        ):
            return False
    return True


def is_loopback_host(host: str) -> bool:
    """Report whether a host is the literal ``localhost`` name or loopback IP."""
    host = host.lower()
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


def parse_redirect_uri(raw: str):
    """Parse one OAuth callback URL, returning ``None`` when it is refused."""
    if not raw or len(raw) > MAX_REDIRECT_URI_LEN:
        return None
    if not valid_url_text(raw) or "#" in raw:
        return None
    try:
        parsed = urlparse(raw)
        port = parsed.port
    except ValueError:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.fragment:
        return None
    if not parsed.netloc or not parsed.hostname:
        return None
    if not validate_url_authority(parsed.netloc):
        return None
    if has_dot_segment(parsed.path):
        return None
    host = parsed.hostname
    if not validate_redirect_host(host):
        return None
    scheme = parsed.scheme.lower()
    if scheme == "https":
        pass
    elif scheme == "http":
        if not is_loopback_host(host):
            return None
    else:
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    return parsed


def is_loopback_redirect(parsed) -> bool:
    """Report whether a parsed callback is plain HTTP on a loopback host."""
    return parsed.scheme.lower() == "http" and is_loopback_host(parsed.hostname or "")


def _force_query(raw: str) -> bool:
    return "?" in raw.split("#", 1)[0]


def redirect_uri_matches(registered: str, requested: str) -> bool:
    """Match a callback against one registered URI under the shared rules."""
    registered_url = parse_redirect_uri(registered)
    requested_url = parse_redirect_uri(requested)
    if registered_url is None or requested_url is None:
        return False
    if not is_loopback_redirect(registered_url) or not is_loopback_redirect(
        requested_url
    ):
        return registered == requested
    return (
        (registered_url.hostname or "").lower()
        == (requested_url.hostname or "").lower()
        and registered_url.path == requested_url.path
        and registered_url.query == requested_url.query
        and _force_query(registered) == _force_query(requested)
    )


def redirect_uri_registered(
    registered: list[str] | tuple[str, ...], requested: str
) -> bool:
    """Report whether a requested callback matches a client's registered set."""
    return any(redirect_uri_matches(uri, requested) for uri in registered)


def origin_only(raw: str) -> str:
    """Return ``scheme://host[:port]`` for logging, or ``invalid``."""
    try:
        parsed = urlparse(raw)
        port = parsed.port
    except ValueError:
        return "invalid"
    if not parsed.scheme or not parsed.hostname:
        return "invalid"
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    if port is not None:
        host = f"{host}:{port}"
    return f"{parsed.scheme}://{host}"


def client_id_for_log(client_id: str) -> str:
    """Keep URL paths, queries and userinfo out of logs."""
    try:
        parsed = urlparse(client_id)
    except ValueError:
        return client_id
    if parsed.scheme.lower() in ("http", "https"):
        return origin_only(client_id)
    return client_id


def client_display(redirect_uri: str) -> tuple[str, str]:
    """Derive generic consent wording and the origin from a callback."""
    parsed = parse_redirect_uri(redirect_uri)
    if parsed is None:
        return "your AI agent", "unknown"
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parsed.port is not None:
        host = f"{host}:{parsed.port}"
    origin = f"{parsed.scheme.lower()}://{host}".lower()
    if is_loopback_redirect(parsed):
        return "local client", origin
    return "web client", origin
