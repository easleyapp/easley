"""Host firewall policy for managed workspace networks.

The policy isolates app containers from the host, cloud metadata and other
workspaces while permitting public egress and same-workspace traffic. The pure
generators validate and render rules; :class:`NetworkPolicy` reads the provider
networks and installs or checks the policy under one cross-process lock.

Callers inject a :class:`~easley_core.runtime.commands.CommandRunner` from
:mod:`easley_core.runtime.commands`. The runner executes fixed provider command
arrays; no shell is involved.

The lock file names use the `v1-<namespace>-<stripe>.lock` layout so every
Easley process coordinates through the same inode for a given lock.
"""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TextIO

from .commands import CommandResult, CommandRunner, CommandStartError

EGRESS_CHAIN = "EASLEY-EGRESS"
HOST_INPUT_CHAIN = "EASLEY-HOST"
DOCKER_USER_CHAIN = "DOCKER-USER"
INPUT_CHAIN = "INPUT"

WORKSPACE_NETWORK_PREFIX = "easley-ws-"

NETWORK_POLICY_TIMEOUT = 60.0
DEFAULT_NETWORK_POLICY_LOCK_ROOT = Path("/run/easley/network-policy")
NETWORK_POLICY_LOCK_KEY = "network-policy:global"

CUSTOM_BRIDGE_OPTION = "com.docker.network.bridge.name"

DEFAULT_LOG_LIMIT = 4096

_LOCK_POLL_INTERVAL = 0.015
_LOCK_STRIPES = 256

_BRIDGE_RE = re.compile(r"br-[0-9a-f]{12}")
_NETWORK_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
_DOCKER_NETWORK_ID_RE = re.compile(r"[0-9a-f]{64}")

_ICMPV6_TYPE_NAMES = {
    "135": "neighbor-solicitation",
    "neighbor-solicitation": "neighbor-solicitation",
    "136": "neighbor-advertisement",
    "neighbor-advertisement": "neighbor-advertisement",
}

_DRIFT_HINT = (
    "installed workspace network policy needs an easley network-init repair"
)

Rules = tuple[tuple[str, ...], ...]


class NetworkPolicyError(RuntimeError):
    """A workspace network policy could not be generated, applied or verified."""


class InvalidNetwork(NetworkPolicyError):
    """Provider or caller network data the policy cannot trust."""


class NetworkPolicyUnconfigured(NetworkPolicyError):
    """No provider command runner was supplied."""


class NetworkPolicyDrift(NetworkPolicyError):
    """The installed policy differs from the rules this installation requires."""


class NetworkPolicyTimeout(NetworkPolicyError):
    """The policy deadline expired while waiting for the lock or a command."""


class NetworkPolicyMode(StrEnum):
    """Select what :meth:`NetworkPolicy.reconcile` does."""

    APPLY = "apply"
    VERIFY = "verify"
    DRY_RUN = "dry-run"


@dataclass(frozen=True, slots=True)
class Network:
    """One workspace's private Docker network.

    ``subnet`` and ``subnet6`` are optional canonical CIDRs; ``bridge`` is the
    Docker-generated interface such as ``br-0123456789ab``.
    """

    name: str
    subnet: str = ""
    subnet6: str = ""
    bridge: str = ""


@dataclass(frozen=True, slots=True)
class ChainRules:
    """One filter-table chain and its ordered rules."""

    chain: str
    rules: Rules


@dataclass(frozen=True, slots=True)
class PolicyJump:
    """One built-in chain that must reach an Easley-owned chain."""

    binary: str
    chain: str
    target: str


@dataclass(frozen=True, slots=True)
class PolicyFamily:
    """One address family's chains and jumps in apply order."""

    restore: str
    label: str
    egress: Rules
    host: Rules
    jumps: tuple[PolicyJump, ...]


@dataclass(frozen=True, slots=True)
class NetworkPolicyPlan:
    """The complete policy for the managed workspace networks that exist now."""

    networks: tuple[Network, ...]
    egress4: Rules
    egress6: Rules
    host4: Rules
    host6: Rules

    def render(self) -> str:
        """Render the policy and repair outline without applying it."""
        return _render_plan(self)


def validate_networks(networks: Sequence[Network]) -> None:
    """Reject anything unsafe to render as an iptables-restore token.

    Ensures every field is printable and that names and bridges are unique.
    """
    names: set[str] = set()
    bridges: set[str] = set()
    for index, network in enumerate(networks):
        try:
            _validate_network(network)
        except InvalidNetwork as exc:
            raise InvalidNetwork(f"network {index}: {exc}") from None
        if network.name in names:
            raise InvalidNetwork(
                f"network {network.name!r}: duplicate network name"
            )
        names.add(network.name)
        if network.bridge in bridges:
            raise InvalidNetwork(
                f"network {network.name!r}: bridge {network.bridge!r} is shared "
                "with another workspace network"
            )
        bridges.add(network.bridge)


def _validate_network(network: Network) -> None:
    if _NETWORK_NAME_RE.fullmatch(network.name) is None:
        raise InvalidNetwork(f"invalid network name {network.name!r}")
    _validate_subnet("IPv4 subnet", network.subnet, ipv4=True)
    _validate_subnet("IPv6 subnet", network.subnet6, ipv4=False)
    if _BRIDGE_RE.fullmatch(network.bridge) is None:
        raise InvalidNetwork(
            f"invalid bridge {network.bridge!r}: want the Docker-generated "
            "br-<12 hex digits> interface"
        )


def _validate_subnet(label: str, cidr: str, *, ipv4: bool) -> None:
    if not cidr:
        return
    try:
        network = ipaddress.ip_network(cidr, strict=True)
    except ValueError as exc:
        raise InvalidNetwork(f"invalid {label} {cidr!r}: {exc}") from None
    if isinstance(network, ipaddress.IPv4Network) != ipv4:
        raise InvalidNetwork(f"invalid {label} {cidr!r}: wrong address family")
    if str(network) != cidr:
        raise InvalidNetwork(
            f"invalid {label} {cidr!r}: want the canonical network "
            f"{str(network)!r}"
        )


def egress_rules(networks: Sequence[Network]) -> Rules:
    """Return the IPv4 EASLEY-EGRESS rules in apply order.

    Established replies, each workspace's own subnet, drops for private and
    special destinations, then RETURN for public egress. Call
    :func:`validate_networks` first.
    """
    rules: list[tuple[str, ...]] = [
        ("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN")
    ]
    for network in networks:
        if network.subnet:
            rules.append(
                ("-s", network.subnet, "-d", network.subnet, "-j", "RETURN")
            )
    rules.extend(
        (
            ("-d", "169.254.169.254/32", "-j", "DROP"),
            ("-d", "169.254.0.0/16", "-j", "DROP"),
            ("-d", "127.0.0.0/8", "-j", "DROP"),
            ("-d", "10.0.0.0/8", "-j", "DROP"),
            ("-d", "172.16.0.0/12", "-j", "DROP"),
            ("-d", "192.168.0.0/16", "-j", "DROP"),
            ("-j", "RETURN"),
        )
    )
    return tuple(rules)


def egress_rules6(networks: Sequence[Network]) -> Rules:
    """Return the IPv6 EASLEY-EGRESS rules mirroring :func:`egress_rules`."""
    rules: list[tuple[str, ...]] = [
        ("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN")
    ]
    for network in networks:
        if network.subnet6:
            rules.append(
                ("-s", network.subnet6, "-d", network.subnet6, "-j", "RETURN")
            )
    rules.extend(
        (
            ("-d", "fd00:ec2::254/128", "-j", "DROP"),
            ("-d", "fe80::/10", "-j", "DROP"),
            ("-d", "::1/128", "-j", "DROP"),
            ("-d", "fc00::/7", "-j", "DROP"),
            ("-d", "::/128", "-j", "DROP"),
            ("-j", "RETURN"),
        )
    )
    return tuple(rules)


def host_input_rules(networks: Sequence[Network]) -> Rules:
    """Return the IPv4 EASLEY-HOST rules: one pair per workspace bridge."""
    validate_networks(networks)
    rules: list[tuple[str, ...]] = []
    for network in networks:
        rules.append(
            (
                "-i",
                network.bridge,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "RETURN",
            )
        )
        rules.append(("-i", network.bridge, "-j", "DROP"))
    return tuple(rules)


def host_input_rules6(networks: Sequence[Network]) -> Rules:
    """Return the IPv6 EASLEY-HOST rules with neighbour discovery allowed."""
    validate_networks(networks)
    rules: list[tuple[str, ...]] = []
    for network in networks:
        rules.append(
            (
                "-i",
                network.bridge,
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "RETURN",
            )
        )
        for icmp_type in ("135", "136"):
            rules.append(
                (
                    "-i",
                    network.bridge,
                    "-p",
                    "ipv6-icmp",
                    "--icmpv6-type",
                    icmp_type,
                    "-j",
                    "RETURN",
                )
            )
        rules.append(("-i", network.bridge, "-j", "DROP"))
    return tuple(rules)


def restore_chains(*chains: ChainRules) -> str:
    """Render one iptables-restore input that recreates the named chains.

    Every chain is created, flushed and repopulated in order under a single
    COMMIT, touching no other chain.
    """
    lines = ["*filter"]
    for chain in chains:
        lines.append(f":{chain.chain} - [0:0]")
        lines.append(f"-F {chain.chain}")
    for chain in chains:
        for rule in chain.rules:
            lines.append(f"-A {chain.chain} {' '.join(rule)}")
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def restore_input(chain: str, rules: Rules) -> str:
    """Render an iptables-restore input for one chain."""
    return restore_chains(ChainRules(chain, rules))


def workspace_network_name(workspace_id: int) -> str:
    """Return the private Docker network name for a workspace."""
    return f"{WORKSPACE_NETWORK_PREFIX}{workspace_id}"


def parse_workspace_network_id(name: str) -> int | None:
    """Return the workspace ID of a canonical managed network name.

    Accepts only the prefix followed by a positive decimal ID with no sign,
    leading zero or trailing text.
    """
    if not name.startswith(WORKSPACE_NETWORK_PREFIX):
        return None
    suffix = name[len(WORKSPACE_NETWORK_PREFIX) :]
    if not suffix.isascii() or not suffix.isdigit():
        return None
    workspace_id = int(suffix, 10)
    if workspace_id <= 0 or workspace_id > 2**63 - 1:
        return None
    if workspace_network_name(workspace_id) != name:
        return None
    return workspace_id


def parse_managed_network_names(out: str) -> tuple[str, ...]:
    """Parse a JSON array of names or of objects carrying a ``name`` field.

    Unreadable output raises instead of returning an empty list, so a provider
    format change cannot silently produce an empty policy.
    """
    body = out.strip()
    if body in ("", "null"):
        return ()
    try:
        data = json.loads(body)
    except ValueError:
        raise InvalidNetwork(
            "network policy: unreadable dokku network:list output"
        ) from None
    if not isinstance(data, list):
        raise InvalidNetwork(
            "network policy: unreadable dokku network:list output"
        )
    if all(isinstance(entry, str) for entry in data):
        return tuple(data)
    if all(isinstance(entry, dict) for entry in data):
        return tuple(_managed_entry_name(entry) for entry in data)
    raise InvalidNetwork("network policy: unreadable dokku network:list output")


def _managed_entry_name(entry: dict) -> str:
    for key, value in entry.items():
        if isinstance(key, str) and key.lower() == "name":
            if isinstance(value, str):
                return value
            break
    raise InvalidNetwork("network policy: unreadable dokku network:list output")


def lock_path(root: str | Path, key: str) -> Path:
    """Return the stripe file a key maps to under ``root``.

    The namespace is selected from the key prefix so source, operation,
    candidate and general locks never share an inode.
    """
    namespace = _lock_namespace(key)
    digest = hashlib.sha256(key.encode()).digest()
    stripe = int.from_bytes(digest[:8], "big") % _LOCK_STRIPES
    return Path(root) / f"v1-{namespace}-{stripe:03d}.lock"


def _lock_namespace(key: str) -> str:
    for namespace in ("source", "operation", "candidate"):
        if key.startswith(f"{namespace}:"):
            return namespace
    return "general"


def prepare_policy_lock(root: str | Path, key: str) -> None:
    """Create and validate the protected lock root and its file.

    Refuses a symlinked root, a root writable by another identity, or a
    symlinked or non-regular lock file instead of following it.
    """
    raw = os.fspath(root)
    if not os.path.isabs(raw) or os.path.normpath(raw) != raw:
        raise NetworkPolicyError(
            f"network policy: lock root {raw} must be a clean absolute path"
        )
    path = Path(raw)
    try:
        _ensure_policy_parent(path.parent)
    except NetworkPolicyError as exc:
        raise NetworkPolicyError(
            f"network policy: shared runtime parent: {exc}"
        ) from None
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise NetworkPolicyError(
                f"network policy: create lock root {path}: {exc.strerror}"
            ) from None
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise NetworkPolicyError(
                f"network policy: inspect lock root {path}: {exc.strerror}"
            ) from None
    except OSError as exc:
        raise NetworkPolicyError(
            f"network policy: inspect lock root {path}: {exc.strerror}"
        ) from None

    if stat.S_ISLNK(info.st_mode):
        raise NetworkPolicyError(
            f"network policy: refusing symlinked lock root {path}"
        )
    if not stat.S_ISDIR(info.st_mode):
        raise NetworkPolicyError(
            f"network policy: lock root {path} is not a directory"
        )
    try:
        _check_policy_owner("lock root", path, info)
    except NetworkPolicyError as exc:
        raise NetworkPolicyError(f"network policy: {exc}") from None
    _check_policy_parent(path.parent)
    _check_policy_lock_file(lock_path(path, key))


def _ensure_policy_parent(path: Path) -> None:
    raw = os.fspath(path)
    if not os.path.isabs(raw) or os.path.normpath(raw) != raw:
        raise NetworkPolicyError(
            f"shared runtime parent {raw} must be a clean absolute path"
        )
    try:
        os.makedirs(path, mode=0o755, exist_ok=True)
    except OSError as exc:
        raise NetworkPolicyError(
            f"create shared runtime parent {path}: {exc.strerror}"
        ) from None
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise NetworkPolicyError(
            f"inspect shared runtime parent {path}: {exc.strerror}"
        ) from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise NetworkPolicyError(
            f"shared runtime parent {path} is not a real directory"
        )
    _check_policy_owner("shared runtime parent", path, info)


def _check_policy_parent(path: Path) -> None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise NetworkPolicyError(
            f"network policy: inspect lock root parent {path}: {exc.strerror}"
        ) from None
    if not stat.S_ISDIR(info.st_mode):
        raise NetworkPolicyError(
            f"network policy: lock root parent {path} is not a directory"
        )
    if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
        raise NetworkPolicyError(
            f"network policy: lock root parent {path} is writable by group or other"
        )


def _check_policy_owner(kind: str, path: Path, info: os.stat_result) -> None:
    if info.st_mode & 0o022:
        raise NetworkPolicyError(f"{kind} {path} is writable by group or other")
    effective = os.geteuid()
    if info.st_uid != effective:
        raise NetworkPolicyError(
            f"{kind} {path} is owned by uid {info.st_uid}, want {effective}"
        )


def _check_policy_lock_file(path: Path) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        try:
            descriptor = os.open(
                path,
                os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW,
                0o600,
            )
        except FileExistsError:
            pass
        except OSError as exc:
            raise NetworkPolicyError(
                f"network policy: create lock file {path}: {exc.strerror}"
            ) from None
        else:
            os.close(descriptor)
        # A first-acquisition race is ordinary: validate the existing inode and
        # let the flock wait serialize the callers.
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise NetworkPolicyError(
                f"network policy: inspect lock file {path}: {exc.strerror}"
            ) from None
    except OSError as exc:
        raise NetworkPolicyError(
            f"network policy: inspect lock file {path}: {exc.strerror}"
        ) from None

    if stat.S_ISLNK(info.st_mode):
        raise NetworkPolicyError(
            f"network policy: refusing symlinked lock file {path}"
        )
    if not stat.S_ISREG(info.st_mode):
        raise NetworkPolicyError(
            f"network policy: lock file {path} is not a regular file"
        )
    try:
        _check_policy_owner("lock file", path, info)
    except NetworkPolicyError as exc:
        raise NetworkPolicyError(f"network policy: {exc}") from None
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW, 0)
    except OSError as exc:
        raise NetworkPolicyError(
            f"network policy: refusing lock file {path}: {exc.strerror}"
        ) from None
    try:
        opened = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if not stat.S_ISREG(opened.st_mode):
        raise NetworkPolicyError(
            f"network policy: lock file {path} is not a regular file"
        )
    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
        raise NetworkPolicyError(
            f"network policy: lock file {path} changed while it was validated"
        )


@dataclass(slots=True)
class PolicyLock:
    """A held policy lock. Release is idempotent."""

    _descriptor: int | None

    def release(self) -> None:
        descriptor, self._descriptor = self._descriptor, None
        if descriptor is None:
            return
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(descriptor)

    def __enter__(self) -> PolicyLock:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.release()


def acquire_policy_lock(
    root: str | Path,
    key: str,
    *,
    deadline: float | None = None,
    cancel: threading.Event | None = None,
) -> PolicyLock:
    """Take the exclusive lock for ``key`` or raise when the deadline expires.

    ``deadline`` is a :func:`time.monotonic` instant. A caller cancellation
    releases the wait immediately.
    """
    path = lock_path(root, key)
    try:
        descriptor = os.open(
            path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        )
    except OSError as exc:
        raise NetworkPolicyError(
            f"network policy: open lock file {path}: {exc.strerror}"
        ) from None
    try:
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            except OSError as exc:
                raise NetworkPolicyError(
                    "network policy: wait for the shared policy lock: "
                    f"{exc.strerror}"
                ) from None
            else:
                return PolicyLock(descriptor)
            if cancel is not None and cancel.is_set():
                raise NetworkPolicyTimeout(
                    "network policy: wait for the shared policy lock: cancelled"
                )
            if deadline is not None and time.monotonic() >= deadline:
                raise NetworkPolicyTimeout(
                    "network policy: wait for the shared policy lock: "
                    "deadline exceeded"
                )
            time.sleep(_LOCK_POLL_INTERVAL)
    except BaseException:
        os.close(descriptor)
        raise


def installed_chain_rules(out: str, chain: str) -> Rules:
    """Return the ordered rule argument lists for one chain from ``-S`` output."""
    prefix = f"-A {chain} "
    rules: list[tuple[str, ...]] = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith(prefix):
            rules.append(tuple(line[len(prefix) :].split()))
    return tuple(rules)


def is_unconditional_jump(tokens: Sequence[str], target: str) -> bool:
    """Report whether tokens are exactly ``-j target`` with no match attached."""
    return len(tokens) == 2 and tokens[0] == "-j" and tokens[1] == target


def rule_jump_target(tokens: Sequence[str]) -> str | None:
    """Return the jump target of one rule."""
    for index in range(len(tokens) - 2, -1, -1):
        if tokens[index] == "-j":
            return tokens[index + 1]
    return None


def count_jump_rules(rules: Sequence[Sequence[str]], target: str) -> int:
    """Count every rule that reaches the target, conditional or not."""
    return sum(1 for rule in rules if rule_jump_target(rule) == target)


def canonical_policy_rule(tokens: Sequence[str]) -> tuple[str, ...]:
    """Turn one rule into sorted option/value pairs.

    Only conntrack, icmp6, tcp and udp matches are accepted, so an unsupported
    module, option, negation or extra match fails verification instead of
    narrowing the rule.
    """
    out: list[str] = []
    proto = ""
    modules: set[str] = set()
    ctstate = icmp_type = dport = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "-m":
            if index + 1 >= len(tokens):
                raise InvalidNetwork("dangling match module")
            module = tokens[index + 1]
            index += 2
            if module not in ("conntrack", "icmp6", "tcp", "udp"):
                raise InvalidNetwork(f"unsupported match module {module!r}")
            modules.add(module)
            continue
        if token == "-j":
            if index + 1 >= len(tokens):
                raise InvalidNetwork("dangling jump target")
            out.append(f"-j {tokens[index + 1]}")
            index += 2
            continue
        if token in (
            "-i",
            "-s",
            "-d",
            "-p",
            "--dport",
            "--ctstate",
            "--icmpv6-type",
        ):
            if index + 1 >= len(tokens):
                raise InvalidNetwork(f"option {token} has no value")
            value = tokens[index + 1]
            index += 2
            if token == "-p":
                if value == "icmpv6":
                    value = "ipv6-icmp"
                proto = value
            elif token == "--dport":
                dport = True
            elif token == "--ctstate":
                ctstate = True
                value = ",".join(sorted(value.split(",")))
            elif token == "--icmpv6-type":
                icmp_type = True
                value = _ICMPV6_TYPE_NAMES.get(value, value)
            out.append(f"{token} {value}")
            continue
        raise InvalidNetwork(f"unexpected token {token!r}")

    if "conntrack" in modules and not ctstate:
        raise InvalidNetwork("conntrack module without ctstate")
    if "icmp6" in modules and (proto != "ipv6-icmp" or not icmp_type):
        raise InvalidNetwork("icmp6 module outside an ICMPv6 type rule")
    if icmp_type and proto != "ipv6-icmp":
        raise InvalidNetwork("icmpv6 type outside an IPv6 ICMP rule")
    if "tcp" in modules and (proto != "tcp" or not dport):
        raise InvalidNetwork("tcp module outside a tcp port rule")
    if "udp" in modules and (proto != "udp" or not dport):
        raise InvalidNetwork("udp module outside a udp port rule")
    if dport and proto not in ("tcp", "udp"):
        raise InvalidNetwork("port outside a tcp or udp rule")
    return tuple(sorted(out))


def compare_chain_rules(out: str, chain: str, want: Rules) -> str:
    """Describe how the installed chain differs from the required sequence.

    Returns an empty string when the ordered rules match. Anything extra,
    missing, duplicated or reordered is a mismatch.
    """
    got = installed_chain_rules(out, chain)
    if len(got) != len(want):
        return (
            f"has {len(got)} rule(s), want {len(want)} in the required order"
        )
    for position, expected_tokens in enumerate(want, start=1):
        try:
            installed = canonical_policy_rule(got[position - 1])
        except InvalidNetwork as exc:
            return (
                f"rule {position} is not a supported policy rule: {exc}"
            )
        try:
            expected = canonical_policy_rule(expected_tokens)
        except InvalidNetwork as exc:
            return f"generated rule {position} is not parseable: {exc}"
        if installed != expected:
            return (
                f"rule {position} is {' '.join(got[position - 1])!r}, want "
                f"{' '.join(expected_tokens)!r}"
            )
    return ""


def _families(plan: NetworkPolicyPlan) -> tuple[PolicyFamily, ...]:
    """Group the chains and jumps per address family in apply order.

    IPv6 is installed first so a host without usable ip6tables fails before an
    IPv4-only policy is left in place.
    """
    return (
        PolicyFamily(
            restore="ip6tables-restore",
            label="IPv6",
            egress=plan.egress6,
            host=plan.host6,
            jumps=_NETWORK_POLICY_JUMPS[:2],
        ),
        PolicyFamily(
            restore="iptables-restore",
            label="IPv4",
            egress=plan.egress4,
            host=plan.host4,
            jumps=_NETWORK_POLICY_JUMPS[2:],
        ),
    )


def _network_policy_jumps() -> tuple[PolicyJump, ...]:
    """Return the required jump set in family apply order.

    The INPUT jump must precede any rule that accepts a workspace bridge and
    the DOCKER-USER jump must precede Docker's own chain tail.
    """
    return _NETWORK_POLICY_JUMPS


_NETWORK_POLICY_JUMPS = (
    PolicyJump("ip6tables", DOCKER_USER_CHAIN, EGRESS_CHAIN),
    PolicyJump("ip6tables", INPUT_CHAIN, HOST_INPUT_CHAIN),
    PolicyJump("iptables", DOCKER_USER_CHAIN, EGRESS_CHAIN),
    PolicyJump("iptables", INPUT_CHAIN, HOST_INPUT_CHAIN),
)


def _render_plan(plan: NetworkPolicyPlan) -> str:
    lines = [f"# {len(plan.networks)} managed workspace network(s)"]
    for network in plan.networks:
        lines.append(
            f"# {network.name} bridge {network.bridge} ipv4 "
            f"{_subnet_or_none(network.subnet)} ipv6 "
            f"{_subnet_or_none(network.subnet6)}"
        )
    for family in _families(plan):
        lines.append(f"{family.restore} -w --noflush <<'EOF'")
        body = restore_chains(
            ChainRules(EGRESS_CHAIN, family.egress),
            ChainRules(HOST_INPUT_CHAIN, family.host),
        )
        lines.extend(body.splitlines())
        lines.append("EOF")
        for jump in family.jumps:
            lines.append(f"{jump.binary} -w -S {jump.chain}")
            lines.append(
                f"{jump.binary} -w -I {jump.chain} 1 -j {jump.target}   "
                "# install the head first, then delete obsolete/duplicate/"
                "conditional jumps by descending index"
            )
    return "\n".join(lines) + "\n"


def _subnet_or_none(subnet: str) -> str:
    return subnet if subnet else "(none)"


@dataclass(frozen=True, slots=True)
class _DockerNetwork:
    """The subset of ``docker network inspect`` this module reads."""

    id: str
    options: dict[str, str]
    subnets: tuple[str, ...]


def _network_document(name: str, out: str) -> _DockerNetwork:
    unreadable = (
        f"network policy: docker network inspect {name}: "
        "unreadable network data"
    )
    try:
        found = json.loads(out)
    except ValueError:
        raise InvalidNetwork(unreadable) from None
    if not isinstance(found, list):
        raise InvalidNetwork(unreadable)
    if len(found) != 1:
        raise InvalidNetwork(
            f"network policy: docker network inspect {name}: "
            f"want exactly one network, got {len(found)}"
        )
    network = found[0]
    if not isinstance(network, dict):
        raise InvalidNetwork(unreadable)
    network_id = network.get("Id")
    options = network.get("Options", {})
    ipam = network.get("IPAM", {})
    if (
        not isinstance(network_id, str)
        or not isinstance(options, dict)
        or not isinstance(ipam, dict)
    ):
        raise InvalidNetwork(unreadable)
    for key, value in options.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise InvalidNetwork(unreadable)
    configs = ipam.get("Config", [])
    if configs is None:
        configs = []
    if not isinstance(configs, list):
        raise InvalidNetwork(unreadable)
    subnets: list[str] = []
    for config in configs:
        if not isinstance(config, dict):
            raise InvalidNetwork(unreadable)
        subnet = config.get("Subnet", "")
        if not isinstance(subnet, str):
            raise InvalidNetwork(unreadable)
        subnets.append(subnet)
    return _DockerNetwork(network_id, options, tuple(subnets))


def _inspect_subnets(name: str, subnets: Sequence[str]) -> tuple[str, str]:
    """Return the single IPv4 and optional IPv6 IPAM subnet.

    An absent IPv4 subnet, an unparsable subnet or two subnets of one family is
    refused, because the policy could otherwise under- or over-cover the
    workspace.
    """
    ipv4 = ipv6 = ""
    for subnet in subnets:
        cidr = subnet.strip()
        if not cidr:
            continue
        try:
            address = ipaddress.ip_interface(cidr)
        except ValueError:
            raise InvalidNetwork(
                f"network policy: workspace network {name} has an unparsable "
                f"IPAM subnet {cidr!r}"
            ) from None
        if isinstance(address, ipaddress.IPv4Interface):
            if ipv4:
                raise InvalidNetwork(
                    f"network policy: workspace network {name} has more than "
                    "one IPv4 subnet"
                )
            ipv4 = cidr
            continue
        if ipv6:
            raise InvalidNetwork(
                f"network policy: workspace network {name} has more than one "
                "IPv6 subnet"
            )
        ipv6 = cidr
    if not ipv4:
        raise InvalidNetwork(
            f"network policy: workspace network {name} has no IPv4 subnet"
        )
    return ipv4, ipv6


def _remaining(deadline: float | None) -> float | None:
    if deadline is None:
        return None
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NetworkPolicyTimeout("network policy: deadline exceeded")
    return remaining


class NetworkPolicy:
    """Apply and verify the host-wide workspace firewall policy.

    ``runner`` is injected from :mod:`easley_core.runtime.commands`. The lock
    root defaults to :data:`DEFAULT_NETWORK_POLICY_LOCK_ROOT`; only tests pass a
    different root.
    """

    def __init__(
        self,
        runner: CommandRunner | None,
        *,
        lock_root: str | Path | None = None,
        log_limit: int = DEFAULT_LOG_LIMIT,
        timeout: float = NETWORK_POLICY_TIMEOUT,
    ) -> None:
        self._runner = runner
        self._lock_root = lock_root
        self._log_limit = log_limit
        self._timeout = timeout

    def plan(
        self,
        *,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
    ) -> NetworkPolicyPlan:
        """Read every managed workspace network and generate the exact rules.

        Changes nothing and rejects any data the pure generators cannot trust.
        """
        if self._runner is None:
            raise NetworkPolicyUnconfigured(
                "provider network policy is not configured"
            )
        deadline = None if timeout is None else time.monotonic() + timeout
        return self._plan(deadline, cancel)

    def ensure_for_workspace(
        self,
        workspace_id: int,
        *,
        timeout: float | None = None,
        cancel: threading.Event | None = None,
    ) -> None:
        """Apply and verify the policy, requiring one workspace's network.

        Runs after the app's network exists and before the build or start that
        makes the app reachable.
        """
        if workspace_id <= 0:
            raise NetworkPolicyError(
                "network policy: workspace id is required"
            )
        self.reconcile(
            NetworkPolicyMode.APPLY,
            required_network=workspace_network_name(workspace_id),
            timeout=timeout,
            cancel=cancel,
        )

    def reconcile(
        self,
        mode: NetworkPolicyMode | str,
        *,
        out: TextIO | None = None,
        required_network: str = "",
        timeout: float | None = None,
        cancel: threading.Event | None = None,
    ) -> None:
        """Render, verify or install the policy under the shared lock.

        One cross-process lock is held from discovery through verification, and
        only ``apply`` mutates the host. ``required_network`` names the network
        an activation depends on.
        """
        if self._runner is None:
            raise NetworkPolicyUnconfigured(
                "provider network policy is not configured"
            )
        try:
            selected = NetworkPolicyMode(mode)
        except ValueError:
            raise NetworkPolicyError(
                f"unknown network policy mode {mode!r}"
            ) from None
        limit = self._timeout if timeout is None else timeout
        if limit < 0:
            raise ValueError("timeout must not be negative")
        deadline = time.monotonic() + min(limit, NETWORK_POLICY_TIMEOUT)

        root = (
            self._lock_root
            if self._lock_root is not None and str(self._lock_root) != ""
            else DEFAULT_NETWORK_POLICY_LOCK_ROOT
        )
        prepare_policy_lock(root, NETWORK_POLICY_LOCK_KEY)
        with acquire_policy_lock(
            root,
            NETWORK_POLICY_LOCK_KEY,
            deadline=deadline,
            cancel=cancel,
        ):
            plan = self._plan(deadline, cancel)
            if required_network and _plan_network(plan, required_network) is None:
                raise NetworkPolicyError(
                    f"network policy: workspace network {required_network} is "
                    "not in the validated managed policy; refusing activation "
                    "(re-run easley network-init after checking the provider "
                    "network)"
                )
            if selected is NetworkPolicyMode.DRY_RUN:
                if out is not None:
                    out.write(plan.render())
                return
            if selected is NetworkPolicyMode.APPLY:
                self._apply(plan, deadline, cancel)
            self._verify(plan, deadline, cancel)
        if out is not None:
            action = (
                "applied and verified"
                if selected is NetworkPolicyMode.APPLY
                else "verified"
            )
            out.write(
                f"workspace network policy {action} for "
                f"{len(plan.networks)} workspace network(s)\n"
            )

    def _plan(
        self,
        deadline: float | None,
        cancel: threading.Event | None,
    ) -> NetworkPolicyPlan:
        networks = self._workspace_networks(deadline, cancel)
        return NetworkPolicyPlan(
            networks=networks,
            egress4=egress_rules(networks),
            egress6=egress_rules6(networks),
            host4=host_input_rules(networks),
            host6=host_input_rules6(networks),
        )

    def _workspace_networks(
        self,
        deadline: float | None,
        cancel: threading.Event | None,
    ) -> tuple[Network, ...]:
        """List the managed networks and keep only the workspace networks.

        A name carrying the workspace prefix without a canonical numeric
        identity is refused rather than skipped. Foreign Dokku networks are
        ignored.
        """
        result = self._command(
            ["dokku", "network:list", "--dokku-managed", "--format", "json"],
            deadline=deadline,
            cancel=cancel,
        )
        if not result.ok:
            raise NetworkPolicyError(
                f"network policy: dokku network:list: {self._detail(result)}"
            )
        names = parse_managed_network_names(_text(result))
        networks: list[Network] = []
        for name in names:
            if parse_workspace_network_id(name) is None:
                if name.startswith(WORKSPACE_NETWORK_PREFIX):
                    raise InvalidNetwork(
                        "network policy: refusing unrecognised managed "
                        f"workspace network {name!r}"
                    )
                continue
            networks.append(self._inspect_workspace_network(name, deadline, cancel))
        networks.sort(key=lambda network: network.name)
        try:
            validate_networks(networks)
        except InvalidNetwork as exc:
            raise InvalidNetwork(f"network policy: {exc}") from None
        return tuple(networks)

    def _inspect_workspace_network(
        self,
        name: str,
        deadline: float | None,
        cancel: threading.Event | None,
    ) -> Network:
        """Read one Docker network's identity and IPAM subnets."""
        result = self._command(
            ["docker", "network", "inspect", name],
            deadline=deadline,
            cancel=cancel,
        )
        if not result.ok:
            raise NetworkPolicyError(
                f"network policy: docker network inspect {name}: "
                f"{self._detail(result)}"
            )
        document = _network_document(name, _text(result))
        if _DOCKER_NETWORK_ID_RE.fullmatch(document.id) is None:
            raise InvalidNetwork(
                f"network policy: workspace network {name} has an "
                "unrecognised Docker network id"
            )
        bridge = f"br-{document.id[:12]}"
        custom = document.options.get(CUSTOM_BRIDGE_OPTION, "").strip()
        if custom and custom != bridge:
            raise InvalidNetwork(
                f"network policy: workspace network {name} uses the custom "
                f"bridge {custom!r}; refusing an interface-scoped host policy"
            )
        ipv4, ipv6 = _inspect_subnets(name, document.subnets)
        return Network(name=name, subnet=ipv4, subnet6=ipv6, bridge=bridge)

    def _apply(
        self,
        plan: NetworkPolicyPlan,
        deadline: float | None,
        cancel: threading.Event | None,
    ) -> None:
        """Install both chains and both jumps per family, IPv6 first."""
        for family in _families(plan):
            body = restore_chains(
                ChainRules(EGRESS_CHAIN, family.egress),
                ChainRules(HOST_INPUT_CHAIN, family.host),
            ).encode()
            result = self._command(
                [family.restore, "-w", "--noflush"],
                stdin=body,
                deadline=deadline,
                cancel=cancel,
            )
            if not result.ok:
                if family.label == "IPv6":
                    raise NetworkPolicyError(
                        "network policy: apply IPv6 chains (ip6tables "
                        "required; refusing an IPv4-only policy): "
                        f"{self._detail(result)}"
                    )
                raise NetworkPolicyError(
                    f"network policy: apply IPv4 chains: {self._detail(result)}"
                )
            for jump in family.jumps:
                self._ensure_jump(jump, deadline, cancel)

    def _ensure_jump(
        self,
        jump: PolicyJump,
        deadline: float | None,
        cancel: threading.Event | None,
    ) -> None:
        """Make one built-in chain start with an unconditional jump.

        Installs the leading jump first, then removes obsolete, duplicate or
        conditional jumps by descending index, so a failed insertion leaves the
        previous protection and a failed cleanup leaves the head in place.
        Foreign rules are never removed.
        """
        result = self._command(
            [jump.binary, "-w", "-S", jump.chain],
            deadline=deadline,
            cancel=cancel,
        )
        if not result.ok:
            raise NetworkPolicyError(
                f"network policy: {jump.binary} -w -S {jump.chain}: "
                f"{self._detail(result)}"
            )
        rules = installed_chain_rules(_text(result), jump.chain)
        if (
            rules
            and is_unconditional_jump(rules[0], jump.target)
            and count_jump_rules(rules, jump.target) == 1
        ):
            return
        result = self._command(
            [jump.binary, "-w", "-I", jump.chain, "1", "-j", jump.target],
            deadline=deadline,
            cancel=cancel,
        )
        if not result.ok:
            raise NetworkPolicyError(
                f"network policy: {jump.binary} -w -I {jump.chain} -j "
                f"{jump.target}: {self._detail(result)}"
            )
        if count_jump_rules(rules, jump.target) == 0:
            return
        # Re-read after the insertion so cleanup indices are the post-insertion
        # ones. The new rule is index 1, so cleanup descends from the last index.
        result = self._command(
            [jump.binary, "-w", "-S", jump.chain],
            deadline=deadline,
            cancel=cancel,
        )
        if not result.ok:
            raise NetworkPolicyError(
                f"network policy: {jump.binary} -w -S {jump.chain} after "
                f"insert: {self._detail(result)}"
            )
        current = installed_chain_rules(_text(result), jump.chain)
        if not current or not is_unconditional_jump(current[0], jump.target):
            raise NetworkPolicyError(
                f"network policy: {jump.binary} chain {jump.chain} changed "
                "while the leading jump was installed; refusing cleanup"
            )
        for index in range(len(current), 1, -1):
            if rule_jump_target(current[index - 1]) != jump.target:
                continue
            result = self._command(
                [jump.binary, "-w", "-D", jump.chain, str(index)],
                deadline=deadline,
                cancel=cancel,
            )
            if not result.ok:
                raise NetworkPolicyError(
                    f"network policy: {jump.binary} -w -D {jump.chain} "
                    f"{index}: {self._detail(result)}"
                )

    def _verify(
        self,
        plan: NetworkPolicyPlan,
        deadline: float | None,
        cancel: threading.Event | None,
    ) -> None:
        """Prove the installed chains match the plan exactly.

        Compares canonicalized rules in order and requires each built-in chain
        to start with an unconditional jump; membership alone cannot detect a
        permissive rule order.
        """
        for family in _families(plan):
            binary = family.restore.removesuffix("-restore")
            for chain, rules in (
                (EGRESS_CHAIN, family.egress),
                (HOST_INPUT_CHAIN, family.host),
            ):
                result = self._command(
                    [binary, "-w", "-S", chain],
                    deadline=deadline,
                    cancel=cancel,
                )
                if not result.ok:
                    raise NetworkPolicyDrift(
                        f"{_DRIFT_HINT}: could not read {binary} chain "
                        f"{chain}: {self._detail(result)}"
                    )
                problem = compare_chain_rules(_text(result), chain, rules)
                if problem:
                    raise NetworkPolicyDrift(
                        f"{_DRIFT_HINT}: {binary} chain {chain}: {problem}"
                    )
        for jump in _network_policy_jumps():
            result = self._command(
                [jump.binary, "-w", "-S", jump.chain],
                deadline=deadline,
                cancel=cancel,
            )
            if not result.ok:
                raise NetworkPolicyDrift(
                    f"{_DRIFT_HINT}: could not read {jump.binary} chain "
                    f"{jump.chain}: {self._detail(result)}"
                )
            rules = installed_chain_rules(_text(result), jump.chain)
            if not rules or not is_unconditional_jump(rules[0], jump.target):
                first = " ".join(rules[0]) if rules else "(no rules)"
                raise NetworkPolicyDrift(
                    f"{_DRIFT_HINT}: {jump.binary} chain {jump.chain} must "
                    f"start with an unconditional -j {jump.target}, found "
                    f"{first!r}"
                )
            for position in range(1, len(rules)):
                if rule_jump_target(rules[position]) == jump.target:
                    raise NetworkPolicyDrift(
                        f"{_DRIFT_HINT}: {jump.binary} chain {jump.chain} "
                        f"repeats the {jump.target} jump at rule {position + 1}"
                    )

    def _command(
        self,
        argv: Sequence[str],
        *,
        stdin: bytes | None = None,
        deadline: float | None,
        cancel: threading.Event | None,
    ) -> CommandResult:
        if self._runner is None:
            raise NetworkPolicyUnconfigured(
                "provider network policy is not configured"
            )
        try:
            return self._runner.run(
                argv,
                timeout=_remaining(deadline),
                cancel=cancel,
                stdin=stdin,
            )
        except CommandStartError as exc:
            raise NetworkPolicyError(
                f"network policy: could not start {argv[0]}"
            ) from exc

    def _detail(self, result: CommandResult) -> str:
        text = (result.stdout + result.stderr).strip().decode("utf-8", "replace")
        if not text:
            if result.timed_out:
                return "timed out"
            if result.cancelled:
                return "was cancelled"
            return f"exited with status {result.returncode}"
        limit = self._log_limit if self._log_limit > 0 else DEFAULT_LOG_LIMIT
        if len(text) > limit:
            text = text[-limit:]
        return text


def _plan_network(plan: NetworkPolicyPlan, name: str) -> Network | None:
    for network in plan.networks:
        if network.name == name and network.bridge:
            return network
    return None


def _text(result: CommandResult) -> str:
    return result.stdout.decode("utf-8", "replace")


__all__ = [
    "ChainRules",
    "CUSTOM_BRIDGE_OPTION",
    "DEFAULT_NETWORK_POLICY_LOCK_ROOT",
    "DOCKER_USER_CHAIN",
    "EGRESS_CHAIN",
    "HOST_INPUT_CHAIN",
    "INPUT_CHAIN",
    "InvalidNetwork",
    "NETWORK_POLICY_LOCK_KEY",
    "NETWORK_POLICY_TIMEOUT",
    "Network",
    "NetworkPolicy",
    "NetworkPolicyDrift",
    "NetworkPolicyError",
    "NetworkPolicyMode",
    "NetworkPolicyPlan",
    "NetworkPolicyTimeout",
    "NetworkPolicyUnconfigured",
    "PolicyJump",
    "PolicyLock",
    "WORKSPACE_NETWORK_PREFIX",
    "acquire_policy_lock",
    "canonical_policy_rule",
    "compare_chain_rules",
    "count_jump_rules",
    "egress_rules",
    "egress_rules6",
    "host_input_rules",
    "host_input_rules6",
    "installed_chain_rules",
    "is_unconditional_jump",
    "lock_path",
    "parse_managed_network_names",
    "parse_workspace_network_id",
    "prepare_policy_lock",
    "restore_chains",
    "restore_input",
    "rule_jump_target",
    "validate_networks",
    "workspace_network_name",
]
