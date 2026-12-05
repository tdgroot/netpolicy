"""
Policy results must match the ipaddress reference implementation.
"""

import ipaddress
import random

import pytest

from netpolicy import Policy

from reference import dense_dataset, reference_policy, string_sorted_policy


def test_format_matches_ipaddress_including_mapped_addresses() -> None:
    rng = random.Random(2)
    bases = [
        ("9.9.9.0", 24, "9.9.9.5"),
        ("::ffff:9.9.9.0", 120, "::ffff:9.9.9.5"),
        ("::9.9.9.0", 120, "::9.9.9.5"),
        ("2001:db8::", 64, "2001:db8::1:0:0:5"),
        ("::", 0, "::1"),
        ("0.0.0.0", 0, "255.255.255.255"),
    ]
    for ip, cidr, allowed in bases:
        deny = [(ip, cidr)]
        allow = [(allowed, 128 if ":" in allowed else 32)]
        assert Policy(deny=deny, allow=allow).render_excluding().decode() == reference_policy(deny, allow)
    for _ in range(2_000):
        value = rng.getrandbits(128) >> rng.choice([0, 16, 32, 80, 96])
        ip = str(ipaddress.IPv6Address(value))
        assert Policy(deny=[ip]).render_excluding().decode() == ip


@pytest.mark.parametrize("seed", range(1500))
def test_policy_matches_reference(seed: int) -> None:
    ips, deny, allow, allowlists = dense_dataset(seed)
    deny_items = [*ips, *deny]
    allow_items = [*allow]
    policy = Policy(deny=deny_items, allow=allow_items)
    for allowed in allowlists:
        assert policy.render_excluding(allowed).decode() == reference_policy(deny_items, [*allow_items, *allowed])


def test_unaffected_allowlist_returns_same_string() -> None:
    policy = Policy(deny=["1.2.3.4", "5.6.7.8"])
    assert policy.render_excluding().decode() == policy.render_excluding(["10.0.0.0/24"]).decode()
    assert policy.render_excluding(["1.2.3.4"]).decode() == "5.6.7.8"
    assert policy.range_count == 2


def test_bare_string_and_pair_inputs() -> None:
    assert Policy(deny="1.2.3.4").render_excluding().decode() == "1.2.3.4"
    assert Policy(deny="1.2.3.4,5.6.7.8").render_excluding().decode() == "1.2.3.4,5.6.7.8"
    assert Policy(deny=("1.2.3.4", 32)).render_excluding().decode() == "1.2.3.4"
    assert Policy(deny=[], allow=("1.2.3.4", 32)).render_excluding().decode() == ""


def test_numeric_order_with_ipv4_before_ipv6() -> None:
    deny = ["10.0.0.1", "9.0.0.1", "2001:db8::", "::1", "2.0.0.0/8", "200.1.1.1", "20::1"]
    assert Policy(deny=deny).render_excluding().decode() == "2.0.0.0/8,9.0.0.1,10.0.0.1,200.1.1.1,::1,20::1,2001:db8::"


def test_nested_and_touching_networks_merge() -> None:
    assert Policy(deny=["1.2.2.0/24", "1.2.3.0/24", "1.2.3.4"]).render_excluding().decode() == "1.2.2.0/23"
    assert Policy(deny=["1.2.3.4", "1.2.3.5", "1.2.3.6"]).render_excluding().decode() == "1.2.3.4/31,1.2.3.6"


def collapsed(rendered: str) -> str:
    """The smallest set of networks covering the same addresses, IPv4 first, in numeric order"""
    networks = [ipaddress.ip_network(network) for network in rendered.split(",") if network]
    result = []
    for version in (4, 6):
        for network in ipaddress.collapse_addresses(n for n in networks if n.version == version):
            result.append(str(network.network_address) if network.num_addresses == 1 else str(network))
    return ",".join(result)


@pytest.mark.parametrize("seed", range(300))
def test_covers_the_same_addresses_as_the_string_sorted_format(seed: int) -> None:
    ips, deny, allow, allowlists = dense_dataset(seed)
    deny_items = [*ips, *deny]
    policy = Policy(deny=deny_items, allow=[*allow])
    for allowed in allowlists:
        old = string_sorted_policy(deny_items, [*allow, *allowed])
        assert policy.render_excluding(allowed).decode() == collapsed(old)


def test_render_excluding_nested_and_duplicate_networks() -> None:
    deny = ["9.9.9.0/24", "9.9.9.5", "9.9.9.5", "9.9.9.128/25", "9.9.9.200", "10.0.0.0/8", "2001:db8::/120"]
    policy = Policy(deny=deny)
    for allowed in (
        ["9.9.9.200"],
        ["9.9.9.5"],
        ["9.9.9.0/25"],
        ["10.1.2.3", "9.9.9.0/24"],
        ["2001:db8::80/121", "9.9.9.1"],
        ["0.0.0.0/0"],
    ):
        assert policy.render_excluding(allowed).decode() == reference_policy(deny, allowed)


def test_comma_separated_string_with_every_kind_of_entry() -> None:
    items = ["1.2.3.4", "10.0.0.0/8", "::1", "2001:db8::/32", "1.2.3.4/255.255.255.0", "9.9.9.9", "01.2.3.4"]
    policy = Policy(deny=",".join(items), skip_invalid_deny=True)
    assert policy.render_excluding().decode() == reference_policy(items[:-1], [])
    assert [entry for entry, _ in policy.skipped] == ["01.2.3.4"]


def test_comma_separated_strings_inside_iterables() -> None:
    flat_deny = ["1.2.3.4", "5.6.7.8", ("9.9.9.0", 24), "10.0.0.1", "2001:db8::1"]
    flat_allow = ["9.9.9.5", "9.9.9.6", "10.0.0.1", "5.6.7.8"]
    policy = Policy(deny=["1.2.3.4,5.6.7.8", ("9.9.9.0", 24), "10.0.0.1,2001:db8::1"], allow=["9.9.9.5,9.9.9.6"])
    assert policy.render_excluding(["10.0.0.1,5.6.7.8"]).decode() == reference_policy(flat_deny, flat_allow)


def test_renders_bytes_and_reuses_the_prebuilt_list() -> None:
    policy = Policy(deny=["1.2.3.4", "5.6.7.8"])
    assert policy.render_excluding() == b"1.2.3.4,5.6.7.8"
    assert policy.render_excluding(["10.0.0.0/24"]) is policy.render_excluding()
    assert policy.render_excluding(["1.2.3.4"]) == b"5.6.7.8"
