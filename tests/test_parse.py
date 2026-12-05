"""
The Rust parser must accept exactly what ipaddress accepts, and reject the rest.
"""

import ipaddress
import random

import pytest

from reference import EDGE_CASES, outcome, policy_range, reference_range


@pytest.mark.parametrize("ip", EDGE_CASES)
def test_parse_edge_cases_match_ipaddress(ip: str) -> None:
    assert outcome(policy_range, ip) == outcome(reference_range, ip)


def test_parse_random_addresses_match_ipaddress() -> None:
    rng = random.Random(0)
    for _ in range(50_000):
        if rng.random() < 0.6:
            ip = str(ipaddress.IPv4Address(rng.getrandbits(32)))
            bits = 32
        else:
            ip = ipaddress.IPv6Address(rng.getrandbits(128) >> rng.choice([0, 32, 64, 96, 112]))
            ip = ip.exploded if rng.random() < 0.3 else str(ip)
            bits = 128
        if rng.random() < 0.5:
            ip += f"/{rng.randrange(0, bits + 2)}"
        assert outcome(policy_range, ip) == outcome(reference_range, ip), ip


def test_parse_fuzzed_ipv6_like_strings_match_ipaddress() -> None:
    """Mangled IPv6 text, to make sure the Rust parser never accepts something ipaddress rejects"""
    rng = random.Random(1)
    pieces = ["", "0", "1", "ff", "FFFF", "12345", "0000", "g", ":", "::", ".", "1.2.3.4", "01.2.3.4", "%1"]
    for _ in range(100_000):
        ip = ":".join(rng.choice(pieces) for _ in range(rng.randrange(1, 11)))
        assert outcome(policy_range, ip) == outcome(reference_range, ip), repr(ip)
