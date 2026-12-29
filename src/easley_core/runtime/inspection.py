"""Read-only parsers for supported Docker and Dokku reports.

These helpers accept already-captured provider output. They perform no I/O
except :func:`read_listening_addresses`, which reads the host TCP tables and is
still read-only. Parsers raise :class:`InspectionError` instead of returning a
valid-looking zero for malformed evidence; callers keep their paired read flags
false when a report is unreadable.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path

LABEL_APP_ID = "app.easley.app.id"
LABEL_SOURCE_VERSION = "app.easley.source.version"
LABEL_SOURCE_DIGEST = "app.easley.source.digest"
LABEL_DOKKU_APP_NAME = "com.dokku.app-name"
MISSING_LABEL_SENTINEL = "<no value>"

SOURCE_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
FULL_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHORT_HEX_RE = re.compile(r"^[0-9a-f]{6,64}$")

_NGINX_LISTEN_RE = re.compile(r"^[ \t]*listen[ \t]+([^\s;]+)", re.MULTILINE)
_WEB_STATUS_RE = re.compile(
    r"^([A-Za-z]+)(?:[ \t]+\(CID:[ \t]*([0-9A-Fa-f]+)\))?$"
)


class InspectionError(ValueError):
    """A provider report or host socket table is not readable."""


@dataclass(frozen=True, slots=True)
class WebContainer:
    """One web process state read from a Dokku process report."""

    state: str
    cid: str


@dataclass(frozen=True, slots=True)
class ProcessReport:
    """The narrow ``ps:report --format json`` subset used for evidence."""

    deployed: bool = False
    deployed_read: bool = False
    processes: int = 0
    processes_read: bool = False
    running: str = ""
    running_read: bool = False
    restore: str = ""
    restore_read: bool = False
    containers: tuple[WebContainer, ...] = ()
    containers_read: bool = False


@dataclass(frozen=True, slots=True)
class ContainerInspect:
    """Container id, image reference and live provider association."""

    container_id: str
    image_ref: str
    app_name: str


@dataclass(frozen=True, slots=True)
class ImageInspect:
    """Image id and baked source identity labels."""

    image_id: str
    app_id: str
    source_version: int
    source_digest: str


@dataclass(frozen=True, slots=True)
class NginxListens:
    """Listen tokens and an optional problem description."""

    listeners: tuple[str, ...]
    problem: str = ""


def parse_process_report(out: str | bytes) -> ProcessReport:
    """Parse the supported process report, rejecting malformed web states."""
    fields = _json(out)
    if not isinstance(fields, dict) or any(
        not isinstance(key, str) or not isinstance(value, str)
        for key, value in fields.items()
    ):
        raise InspectionError("process report is not a string map")

    deployed = deployed_read = False
    value = fields.get("deployed")
    if value == "true":
        deployed, deployed_read = True, True
    elif value == "false":
        deployed_read = True

    processes = 0
    processes_read = False
    value = fields.get("processes")
    if value is not None:
        try:
            quantity = int(value, 10)
        except (TypeError, ValueError):
            quantity = -1
        if quantity >= 0:
            processes, processes_read = quantity, True

    running = ""
    running_read = False
    value = fields.get("running")
    if value in ("true", "false", "mixed"):
        running, running_read = value, True

    restore = ""
    restore_read = False
    value = fields.get("restore")
    if value in ("true", "false"):
        restore, restore_read = value, True

    containers = tuple(
        _web_container(fields[key])
        for key in sorted(fields)
        if _is_web_status_key(key)
    )
    return ProcessReport(
        deployed=deployed,
        deployed_read=deployed_read,
        processes=processes,
        processes_read=processes_read,
        running=running,
        running_read=running_read,
        restore=restore,
        restore_read=restore_read,
        containers=containers,
        containers_read=bool(containers),
    )


def parse_formations(out: str | bytes) -> dict[str, int]:
    """Parse a ``ps:scale --format json`` formation report."""
    entries = _json(out)
    if not isinstance(entries, list):
        raise InspectionError("formation report is not a list")
    formations: dict[str, int] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise InspectionError("formation entry is not an object")
        process_type = entry.get("process_type")
        quantity = entry.get("quantity")
        if not isinstance(process_type, str) or not process_type.strip():
            raise InspectionError("formation entry has no process type")
        if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 0:
            raise InspectionError("formation entry has no valid quantity")
        if process_type in formations:
            raise InspectionError("duplicate formation process type")
        formations[process_type] = quantity
    return formations


def parse_scale_web(out: str | bytes) -> int:
    """Return the web quantity; an absent web entry means zero."""
    return parse_formations(out).get("web", 0)


def parse_port_map_json(out: str | bytes) -> tuple[str, ...]:
    """Parse a ``ports:report --ports-map-json`` document."""
    entries = _json(out)
    if not isinstance(entries, list):
        raise InspectionError("port map is not a list")
    result: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise InspectionError("port map entry is not an object")
        scheme = entry.get("scheme")
        host_port = entry.get("host_port")
        container_port = entry.get("container_port")
        if not isinstance(scheme, str) or not scheme:
            raise InspectionError("port map entry has no scheme")
        if (
            isinstance(host_port, bool)
            or not isinstance(host_port, int)
            or host_port < 1
        ):
            raise InspectionError("port map entry has no valid host port")
        if (
            isinstance(container_port, bool)
            or not isinstance(container_port, int)
            or container_port < 1
        ):
            raise InspectionError("port map entry has no valid container port")
        result.append(f"{scheme}:{host_port}:{container_port}")
    return tuple(result)


def parse_nginx_listens(config: str, port: int) -> NginxListens:
    """Parse generated nginx listen directives for one loopback port."""
    listeners: list[str] = []
    problems: list[str] = []
    saw_expected = False
    for match in _NGINX_LISTEN_RE.finditer(config):
        token = match.group(1)
        listeners.append(token)
        if ":" not in token:
            problems.append(f"bare (wildcard) listener: {token}")
            continue
        host, token_port = _split_listen(token)
        if host is None:
            problems.append(f"malformed listener: {token}")
            continue
        if token_port != port:
            problems.append(f"unexpected listener: {token}")
            continue
        if host in ("127.0.0.1", "::1"):
            saw_expected = True
        else:
            problems.append(f"non-loopback listener: {token}")

    if not listeners:
        return NginxListens((), "no listen directives in generated nginx config")
    if not saw_expected:
        problems.append(f"no listener on expected port {port}")
    return NginxListens(tuple(listeners), "\n".join(problems))


def parse_proc_net(
    data: bytes | str,
    *,
    ipv6: bool,
    port: int,
) -> tuple[str, ...]:
    """Return listening addresses on ``port`` from one ``/proc/net/tcp*`` file."""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    addresses: list[str] = []
    for index, line in enumerate(text.splitlines()):
        fields = line.split()
        if not fields or index == 0:
            continue
        if len(fields) < 4:
            raise InspectionError("malformed tcp row")
        if fields[3] != "0A":
            continue
        local, separator, port_hex = fields[1].partition(":")
        if not separator or not port_hex:
            raise InspectionError("malformed local address")
        try:
            local_port = int(port_hex, 16)
        except ValueError as exc:
            raise InspectionError("malformed local port") from exc
        if local_port < 0 or local_port > 0xFFFF:
            raise InspectionError("malformed local port")
        if local_port != port:
            continue
        address = _proc_address(local, ipv6)
        addresses.append(
            f"[{address}]:{port}" if ipv6 else f"{address}:{port}"
        )
    return tuple(addresses)


def read_listening_addresses(
    port: int,
    *,
    tcp: Path = Path("/proc/net/tcp"),
    tcp6: Path = Path("/proc/net/tcp6"),
) -> tuple[str, ...]:
    """Read both host TCP tables and return sorted unique listeners on ``port``."""
    try:
        v4 = tcp.read_bytes()
    except OSError as exc:
        raise InspectionError(f"read {tcp}: {exc}") from exc
    try:
        v6 = tcp6.read_bytes()
    except OSError as exc:
        raise InspectionError(f"read {tcp6}: {exc}") from exc
    try:
        addresses = parse_proc_net(v4, ipv6=False, port=port)
        addresses += parse_proc_net(v6, ipv6=True, port=port)
    except InspectionError as exc:
        raise InspectionError(f"parse host TCP table: {exc}") from exc
    return tuple(sorted(set(addresses)))


def parse_container_inspect(out: str) -> ContainerInspect | None:
    """Parse the narrow ``docker inspect`` container identity format."""
    line = _first_line(out)
    if line is None:
        return None
    fields = line.split("|")
    if len(fields) != 3:
        return None
    return ContainerInspect(
        container_id=fields[0].strip().lower(),
        image_ref=fields[1].strip().lower(),
        app_name=fields[2].strip(),
    )


def parse_image_inspect(out: str) -> ImageInspect | None:
    """Parse the narrow ``docker image inspect`` identity format."""
    line = _first_line(out)
    if line is None:
        return None
    fields = line.split("|")
    if len(fields) != 4:
        return None
    source_version = 0
    try:
        source_version = int(normalize_label_sentinel(fields[2]), 10)
    except ValueError:
        pass
    return ImageInspect(
        image_id=fields[0].strip().lower(),
        app_id=normalize_label_sentinel(fields[1]),
        source_version=source_version,
        source_digest=normalize_label_sentinel(fields[3]),
    )


def normalize_label_sentinel(value: str) -> str:
    """Map Docker's absent-label sentinel to an absent value."""
    value = value.strip()
    return "" if value == MISSING_LABEL_SENTINEL else value


def app_listed(out: str, app: str) -> bool:
    """Report whether the exact app name appears as a line in ``apps:list``."""
    return any(line.strip() == app for line in out.splitlines())


def parse_attached_network_value(value: str) -> tuple[str, ...]:
    """Split one computed attach value into effective network names."""
    return tuple(part for item in value.split(",") if (part := item.strip()))


def single_report_value(out: str) -> str:
    """Return one report flag value, rejecting multi-line output."""
    value = out.strip()
    if "\r" in value or "\n" in value:
        raise InspectionError("provider report returned more than one line")
    return value


def _json(out: str | bytes):
    try:
        return json.loads(out)
    except (TypeError, ValueError) as exc:
        raise InspectionError("provider report is not valid JSON") from exc


def _is_web_status_key(key: str) -> bool:
    if key == "status-web":
        return True
    if not key.startswith("status-web."):
        return False
    suffix = key.removeprefix("status-web.")
    return bool(suffix) and suffix.isascii() and suffix.isdigit()


def _web_container(value: str) -> WebContainer:
    match = _WEB_STATUS_RE.fullmatch(value.strip())
    if match is None:
        raise InspectionError("malformed web status")
    return WebContainer(
        state=match.group(1).lower(),
        cid=(match.group(2) or "").lower(),
    )


def _split_listen(token: str) -> tuple[str | None, int]:
    if token.startswith("["):
        end = token.find("]")
        if end < 0 or token[end + 1 : end + 2] != ":":
            return None, 0
        host, port_text = token[1:end], token[end + 2 :]
    else:
        host, separator, port_text = token.rpartition(":")
        if not separator or not host:
            return None, 0
    try:
        port = int(port_text, 10)
    except ValueError:
        return None, 0
    if port < 1 or port > 65535:
        return None, 0
    return host, port


def _proc_address(text: str, ipv6: bool) -> str:
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise InspectionError("malformed address") from exc
    if ipv6:
        if len(raw) != 16:
            raise InspectionError("malformed IPv6 address")
        swapped = bytearray(16)
        for index in range(0, 16, 4):
            swapped[index : index + 4] = raw[index : index + 4][::-1]
        return str(ipaddress.IPv6Address(bytes(swapped)))
    if len(raw) != 4:
        raise InspectionError("malformed IPv4 address")
    return str(ipaddress.IPv4Address(bytes(reversed(raw))))


def _first_line(out: str) -> str | None:
    for line in out.splitlines():
        line = line.strip()
        if line:
            return line
    return None


__all__ = [
    "ContainerInspect",
    "FULL_HEX_RE",
    "IMAGE_REF_RE",
    "ImageInspect",
    "InspectionError",
    "LABEL_APP_ID",
    "LABEL_DOKKU_APP_NAME",
    "LABEL_SOURCE_DIGEST",
    "LABEL_SOURCE_VERSION",
    "MISSING_LABEL_SENTINEL",
    "NginxListens",
    "ProcessReport",
    "SHORT_HEX_RE",
    "SOURCE_DIGEST_RE",
    "WebContainer",
    "app_listed",
    "normalize_label_sentinel",
    "parse_attached_network_value",
    "parse_container_inspect",
    "parse_formations",
    "parse_image_inspect",
    "parse_nginx_listens",
    "parse_port_map_json",
    "parse_proc_net",
    "parse_process_report",
    "parse_scale_web",
    "read_listening_addresses",
    "single_report_value",
]
