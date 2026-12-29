"""Socket-free policy-owner acceptance against a fake provider runner."""

import io
import json

import pytest

from easley_core.runtime.commands import CommandResult
from easley_core.runtime.network import (
    EGRESS_CHAIN,
    HOST_INPUT_CHAIN,
    Network,
    NetworkPolicy,
    NetworkPolicyDrift,
    NetworkPolicyError,
    NetworkPolicyMode,
)


class FakeRunner:
    """Serve scripted provider output and record every argv."""

    def __init__(self, responses):
        self.responses = dict(responses)
        self.calls = []
        self.inputs = {}

    def run(self, argv, *, timeout=None, cancel=None, stdin=None):
        key = " ".join(argv)
        self.calls.append((key, timeout))
        if stdin is not None:
            self.inputs[key] = stdin
        if key not in self.responses:
            raise AssertionError(f"unexpected provider command: {key}")
        return CommandResult(
            argv=tuple(argv),
            returncode=0,
            stdout=self.responses[key].encode(),
        )


def docker_network(network_id, *subnets):
    return json.dumps(
        [
            {
                "Id": network_id,
                "Options": {"com.docker.network.bridge.name": ""},
                "IPAM": {"Config": [{"Subnet": subnet} for subnet in subnets]},
            }
        ]
    )


def chain_output(chain, rules):
    return "".join(f"-A {chain} {' '.join(rule)}\n" for rule in rules)


def discovery():
    return {
        "dokku network:list --dokku-managed --format json": (
            '["easley-ws-1","easley-ws-2","dokku0"]'
        ),
        "docker network inspect easley-ws-1": docker_network(
            "0123456789ab" + "0" * 52, "172.30.0.0/16", "fd00:1::/64"
        ),
        "docker network inspect easley-ws-2": docker_network(
            "0123456789cd" + "0" * 52, "172.31.0.0/16"
        ),
    }


def installed(plan):
    responses = {
        "ip6tables-restore -w --noflush": "",
        "iptables-restore -w --noflush": "",
    }
    for binary, egress, host in (
        ("ip6tables", plan.egress6, plan.host6),
        ("iptables", plan.egress4, plan.host4),
    ):
        responses[f"{binary} -w -S {EGRESS_CHAIN}"] = chain_output(
            EGRESS_CHAIN, egress
        )
        responses[f"{binary} -w -S {HOST_INPUT_CHAIN}"] = chain_output(
            HOST_INPUT_CHAIN, host
        )
        responses[f"{binary} -w -S DOCKER-USER"] = (
            f"-A DOCKER-USER -j {EGRESS_CHAIN}\n"
        )
        responses[f"{binary} -w -S INPUT"] = (
            f"-P INPUT ACCEPT\n-A INPUT -j {HOST_INPUT_CHAIN}\n"
        )
    return responses


def policy(responses, tmp_path):
    return NetworkPolicy(
        FakeRunner(discovery() | responses), lock_root=tmp_path / "locks"
    )


def test_network_policy_applies_ipv6_first_and_rejects_ordered_drift(tmp_path):
    plan = NetworkPolicy(FakeRunner(discovery()), lock_root=tmp_path / "locks").plan()

    assert plan.networks == (
        Network(
            "easley-ws-1", "172.30.0.0/16", "fd00:1::/64", "br-0123456789ab"
        ),
        Network("easley-ws-2", "172.31.0.0/16", "", "br-0123456789cd"),
    )
    assert plan.egress4[1] == (
        "-s", "172.30.0.0/16", "-d", "172.30.0.0/16", "-j", "RETURN",
    )
    assert plan.egress4[-1] == ("-j", "RETURN")
    assert plan.host6[1:3] == (
        ("-i", "br-0123456789ab", "-p", "ipv6-icmp", "--icmpv6-type", "135",
         "-j", "RETURN"),
        ("-i", "br-0123456789ab", "-p", "ipv6-icmp", "--icmpv6-type", "136",
         "-j", "RETURN"),
    )

    runner = FakeRunner(discovery() | installed(plan))
    out = io.StringIO()
    NetworkPolicy(runner, lock_root=tmp_path / "locks").reconcile(
        NetworkPolicyMode.APPLY, out=out
    )
    commands = [key for key, _ in runner.calls]
    restore6 = commands.index("ip6tables-restore -w --noflush")
    restore4 = commands.index("iptables-restore -w --noflush")
    assert restore6 < restore4
    assert commands.index("ip6tables -w -S INPUT") > restore6
    assert commands.index("iptables -w -S DOCKER-USER") > restore4
    assert b"-A EASLEY-EGRESS -s fd00:1::/64 -d fd00:1::/64 -j RETURN" in (
        runner.inputs["ip6tables-restore -w --noflush"]
    )
    assert "2 workspace network(s)" in out.getvalue()

    # Real ip6tables prints the implicit match module, ICMPv6 type names and a
    # canonical connection-state order; the same installed policy must verify.
    normalized = {
        key: value
        .replace(
            "-p ipv6-icmp --icmpv6-type 135",
            "-p ipv6-icmp -m icmp6 --icmpv6-type neighbor-solicitation",
        )
        .replace(
            "-p ipv6-icmp --icmpv6-type 136",
            "-p ipv6-icmp -m icmp6 --icmpv6-type neighbor-advertisement",
        )
        .replace("--ctstate ESTABLISHED,RELATED", "--ctstate RELATED,ESTABLISHED")
        for key, value in installed(plan).items()
    }
    policy(normalized, tmp_path).reconcile(NetworkPolicyMode.VERIFY)

    reordered = dict(installed(plan))
    reordered[f"iptables -w -S {EGRESS_CHAIN}"] = chain_output(
        EGRESS_CHAIN, plan.egress4[-1:] + plan.egress4[:-1]
    )
    with pytest.raises(NetworkPolicyDrift, match="network-init"):
        policy(reordered, tmp_path).reconcile(NetworkPolicyMode.VERIFY)

    linked = tmp_path / "linked"
    linked.symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    untouched = FakeRunner(discovery() | installed(plan))
    with pytest.raises(NetworkPolicyError, match="symlink"):
        NetworkPolicy(untouched, lock_root=linked).reconcile(
            NetworkPolicyMode.VERIFY
        )
    assert untouched.calls == []
