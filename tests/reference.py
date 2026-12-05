"""
A straightforward ipaddress based reference implementation, plus shared data and
helpers for checking netpolicy against it.
"""

import bisect
import ipaddress
import random
from collections.abc import Iterable

import pytest

from netpolicy import Policy

type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
type NetworkItem = str | tuple[str, int]


def to_network(item: NetworkItem) -> IPNetwork:
    if isinstance(item, str):
        return ipaddress.ip_network(item, strict=False)
    ip, cidr = item
    return ipaddress.ip_network(f"{ip}/{cidr}", strict=False)


def merged(networks: Iterable[IPNetwork]) -> list[tuple[int, int]]:
    """Sorted (first, last) address ranges of the networks, with overlapping and touching ones joined"""
    ranges: list[tuple[int, int]] = []
    for first, last in sorted((int(n.network_address), int(n.broadcast_address)) for n in networks):
        if ranges and first <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], last))
        else:
            ranges.append((first, last))
    return ranges


def reference_policy(deny_items: Iterable[NetworkItem], allow_items: Iterable[NetworkItem]) -> str:
    """The denied addresses minus the allowed ones, as the smallest set of networks, IPv4 first, numeric order"""
    deny = [to_network(item) for item in deny_items]
    allow = [to_network(item) for item in allow_items]
    rendered = []
    for version, address_class in ((4, ipaddress.IPv4Address), (6, ipaddress.IPv6Address)):
        remaining = merged(n for n in deny if n.version == version)
        for allowed_first, allowed_last in merged(n for n in allow if n.version == version):
            pieces = []
            for first, last in remaining:
                if allowed_last < first or allowed_first > last:
                    pieces.append((first, last))
                    continue
                if first < allowed_first:
                    pieces.append((first, allowed_first - 1))
                if allowed_last < last:
                    pieces.append((allowed_last + 1, last))
            remaining = pieces
        for first, last in remaining:
            for network in ipaddress.summarize_address_range(address_class(first), address_class(last)):
                rendered.append(str(network.network_address) if network.num_addresses == 1 else str(network))
    return ",".join(rendered)


def string_sorted_policy(deny_items: Iterable[NetworkItem], allow_items: Iterable[NetworkItem]) -> str:
    """The output format before 0.3: every denied network carved separately, sorted as strings"""
    deny = [to_network(item) for item in deny_items]
    allow = [to_network(item) for item in allow_items]

    merged: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    for version in (4, 6):
        for first, last in sorted(
            (int(n.network_address), int(n.broadcast_address)) for n in allow if n.version == version
        ):
            if merged[version] and first <= merged[version][-1][1] + 1:
                merged[version][-1] = (merged[version][-1][0], max(merged[version][-1][1], last))
            else:
                merged[version].append((first, last))
    starts = {version: [first for first, _ in ranges] for version, ranges in merged.items()}

    remaining: list[IPNetwork] = []
    for network in deny:
        excluded = merged[network.version]
        first, last = int(network.network_address), int(network.broadcast_address)
        index = bisect.bisect_right(starts[network.version], last) - 1
        overlapping = []
        while index >= 0 and excluded[index][1] >= first:
            overlapping.append(excluded[index])
            index -= 1
        if not overlapping:
            remaining.append(network)
            continue
        address_class = type(network.network_address)
        cursor = first
        for excluded_first, excluded_last in reversed(overlapping):
            if excluded_first > cursor:
                remaining.extend(
                    ipaddress.summarize_address_range(address_class(cursor), address_class(excluded_first - 1))
                )
            cursor = max(cursor, excluded_last + 1)
        if cursor <= last:
            remaining.extend(ipaddress.summarize_address_range(address_class(cursor), address_class(last)))

    formatted = {
        str(network.network_address) if network.num_addresses == 1 else str(network) for network in remaining
    }
    return ",".join(sorted(formatted))


def render(policy: Policy, allowlist: NetworkItem | Iterable[NetworkItem] = ()) -> str:
    return policy.render_excluding(allowlist).decode()


def reference_range(ip: str) -> tuple[int, int, int]:
    network = ipaddress.ip_network(ip, strict=False)
    return network.version, int(network.network_address), int(network.broadcast_address)


def policy_range(ip: str) -> tuple[int, int, int]:
    rendered = render(Policy(deny=[ip]))
    network = ipaddress.ip_network(rendered, strict=False)
    return network.version, int(network.network_address), int(network.broadcast_address)


def outcome(fn, ip: str) -> tuple[str, object]:
    try:
        return "ok", fn(ip)
    except Exception as exc:
        return "error", (type(exc), str(exc))


EDGE_CASES = [
    "1.2.3.4", "1.2.3.4/32", "1.2.3.4/24", "1.2.3.4/0", "0.0.0.0/0", "255.255.255.255",
    "255.255.255.255/31", "1.2.3.4/33", "1.2.3.4/", "/24", "", " 1.2.3.4", "1.2.3.4 ",
    "1.2.3.4/ 24", "1.2.3.4/24 ", "1.2.3.4/024", "1.2.3.4/+24", "1.2.3.4/-1", "01.2.3.4",
    "1.2.3.04", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.4/255.255.255.0", "1.2.3.4/0.0.0.255",
    "1.2.3.4/24/24", "1.2.3.4/٢٤", "1.2.3.4/99999999999999999999", "::", "::/0", "::1",
    "2001:db8::/32", "2001:DB8::1/64", "2001:db8::1/129", "fe80::1%eth0", "fe80::1%eth0/64",
    "::ffff:1.2.3.4", "::ffff:1.2.3.04", "::1.2.3.4", "1::2::3", "12345::", "1:2:3:4:5:6:7:8",
    "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8::",
    "::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", ":1::", "1::2:",
    ":::", "1:::2", "a.b.c.d", "1.2.3.4\x00", "1.2.3.4/32\n", "１.2.3.4",
]


def dense_dataset(seed: int):
    """Tiny address space so everything overlaps: nested deny ranges, allows inside denies and the other way"""
    rng = random.Random(seed)
    base4 = ipaddress.IPv4Address("9.9.0.0")
    base6 = ipaddress.IPv6Address(rng.choice(["2001:db8::", "::ffff:9.9.0.0", "::"]))

    def network() -> tuple[str, int]:
        if rng.random() < 0.75:
            return str(base4 + rng.randrange(4096)), rng.choice([32, 31, 30, 28, 26, 24, 22, 20])
        return str(base6 + rng.randrange(4096)), rng.choice([128, 127, 124, 120, 116])

    ips = [str(base4 + rng.randrange(4096)) for _ in range(rng.randrange(0, 300))]
    ips += [str(base6 + rng.randrange(4096)) for _ in range(rng.randrange(0, 30))]
    if rng.random() < 0.1:
        ips += ["255.255.255.255", "0.0.0.0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"]
    deny = {network() for _ in range(rng.randrange(0, 25))}
    if rng.random() < 0.05:
        deny.add(("0.0.0.0", 0))
    if rng.random() < 0.05:
        deny.add(("255.255.255.254", 31))
    allow = {network() for _ in range(rng.randrange(0, 15))}
    if rng.random() < 0.05:
        allow.add(("::", 0))
    if rng.random() < 0.05:
        allow.add(("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff0", 124))
    allowlists = []
    for _ in range(4):
        allowed = []
        for _ in range(rng.randrange(0, 8)):
            ip, prefix = network()
            allowed.append(ip if rng.random() < 0.4 else f"{ip}/{prefix}")
        allowlists.append(allowed)
    return ips, frozenset(deny), frozenset(allow), allowlists


def ipaddress_error(item: NetworkItem) -> str:
    with pytest.raises(ValueError) as error:
        to_network(item)
    return str(error.value)


INVALID_ITEMS: list[NetworkItem] = [
    *(ip for ip in EDGE_CASES if outcome(reference_range, ip)[0] == "error"),
    ("1.2.3.4", 33),
    ("1.2.3.4", -1),
    ("::1", 129),
    ("nope", 24),
]
