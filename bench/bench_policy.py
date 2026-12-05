"""
Benchmarks Policy on a production shaped data set: 120K feed entries scattered over the internet with a few
IPv6, a couple of thousand deny rules and a few hundred allow rules, some of which overlap.

    uv run python bench/bench_policy.py
    uv run python bench/bench_policy.py --digest   # print a digest of every output, to compare builds
"""

import argparse
import hashlib
import ipaddress
import random
import statistics
import time
from collections.abc import Callable

from netpolicy import Policy


def dataset(seed: int = 1, entries: int = 120_000, v6_share: float = 0.02):
    rng = random.Random(seed)
    feed = []
    for _ in range(entries):
        if rng.random() < v6_share:
            feed.append(str(ipaddress.IPv6Address((0x2001 << 112) | rng.getrandbits(100))))
        else:
            feed.append(str(ipaddress.IPv4Address(rng.getrandbits(32))))
    feed += rng.sample(feed, 500)

    deny = [
        (str(ipaddress.IPv4Address(rng.getrandbits(32))), rng.choice([32, 32, 32, 28, 24, 24, 22, 16]))
        for _ in range(2000)
    ]
    deny += [
        (str(ipaddress.IPv6Address((0x2A01 << 112) | rng.getrandbits(100))), rng.choice([48, 64, 128]))
        for _ in range(30)
    ]
    allow = [
        (str(ipaddress.IPv4Address(rng.getrandbits(32))), rng.choice([32, 32, 29, 24])) for _ in range(300)
    ]
    for ip, prefix in rng.sample(deny[:2000], 40):
        network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
        if network.num_addresses > 1:
            allow.append((str(network.network_address + rng.randrange(network.num_addresses)), 32))
    for ip in rng.sample(feed[:entries], 40):
        allow.append((ip, 128 if ":" in ip else 32))
    for ip, prefix in rng.sample(deny[:2000], 10):
        allow.append((ip, max(prefix - 2, 8)))

    def allowlist(seed: int, extra: list[str]) -> list[str]:
        rng = random.Random(seed)
        ips = ["10.0.0.0/24", "192.168.255.0/24", "172.16.4.0/24", "10.1.2.3"]
        for _ in range(20):
            ip = str(ipaddress.IPv4Address(rng.getrandbits(32)))
            ips.append(ip if rng.random() < 0.5 else f"{ip}/{rng.choice([24, 28, 29])}")
        return ips + extra

    quiet = allowlist(7, [])
    overlapping = allowlist(3, [feed[10], f"{deny[0][0]}/16"])
    return feed, deny, allow, quiet, overlapping


def timed(fn: Callable[[], object], rounds: int) -> tuple[float, float]:
    times = []
    for _ in range(rounds):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter() - start) * 1000)
    return min(times), statistics.median(times)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--digest", action="store_true")
    args = parser.parse_args()

    feed, deny, allow, quiet, overlapping = dataset()
    joined = ",".join(feed)
    policy = Policy(deny=[*feed, *deny], allow=allow)

    if args.digest:
        outputs = [
            policy.render_excluding(),
            policy.render_excluding(quiet),
            policy.render_excluding(overlapping),
            Policy(deny=joined, allow=allow).render_excluding(overlapping),
        ]
        for output in outputs:
            data = output if isinstance(output, bytes) else output.encode()
            print(len(data), hashlib.sha256(data).hexdigest()[:16])
        return

    cases = [
        ("build from comma-separated feed", lambda: Policy(deny=joined, allow=allow)),
        ("build from list of strings", lambda: Policy(deny=[*feed, *deny], allow=allow)),
        ("build from feed + rules, split first", lambda: Policy(deny=[*joined.split(","), *deny], allow=allow)),
        ("build from feed + rules in one list", lambda: Policy(deny=[joined, *deny], allow=allow)),
        ("render, allowlist not overlapping", lambda: policy.render_excluding(quiet)),
        ("render, allowlist overlapping", lambda: policy.render_excluding(overlapping)),
    ]
    print(f"{len(feed)} feed entries, {len(deny)} deny rules, {len(allow)} allow rules")
    for name, fn in cases:
        try:
            fn()
        except ValueError:
            # Versions before 0.3 only split a comma-separated string passed on its own
            print(f"{name:36} not supported")
            continue
        best, median = timed(fn, args.rounds)
        print(f"{name:36} best {best:8.3f} ms   median {median:8.3f} ms")


if __name__ == "__main__":
    main()
