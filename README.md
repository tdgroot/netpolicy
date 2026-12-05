# netpolicy

Compiles deny and allow rules into an effective network policy. Written in Rust with PyO3.

`deny` and `allow` accept IP addresses, CIDR networks, and `(ip, cidr)` pairs. Pass a single string or pair, or an iterable of them. Any string may contain comma-separated networks, so a comma-separated feed and a list of rules go in one call: `Policy(deny=[feed, *rules])`. Allowed ranges are carved out of the denied ones. What remains is summarized into the smallest possible set of networks, in numeric order with IPv4 before IPv6, and joined with commas. Networks inside other denied networks, or next to them, merge into one.

```python
from netpolicy import Policy

policy = Policy(
    deny=["1.2.3.4", "5.6.7.8", ("9.9.9.0", 24)],
    allow=[("9.9.9.5", 32)],
)
policy.render_excluding(["5.6.7.8", "10.0.0.0/24"])  # more networks to allow, b"1.2.3.4,9.9.9.0/30,..."
```

Build `Policy` once and keep it for as long as its input stays the same. `render_excluding()` returns the comma-separated block list as ASCII bytes, with the additional allowed networks removed. If none of them overlap the policy, the result is unchanged. Call `.decode()` on it if you need a `str`.

## Invalid deny entries

An invalid entry raises `ValueError` by default. When the deny list comes from an external feed, one bad entry shouldn't break the whole policy. Pass `skip_invalid_deny=True` to leave invalid deny entries out. They're listed in `skipped` with their error message:

```python
policy = Policy(deny=feed, allow=allowed, skip_invalid_deny=True)
if policy.skipped:
    entry, error = policy.skipped[0]
    logger.warning("Skipped %d invalid deny entries, first: %s", len(policy.skipped), error)
```

Invalid allow entries always raise, because skipping one would block addresses that are meant to be allowed. The same goes for `render_excluding()`. Entries that are neither a string nor an `(ip, cidr)` pair raise `TypeError` in both modes, since that's a bug in the caller rather than bad data.

Keep an eye on the number of skipped entries. If the feed changes format, every entry fails and the policy comes out empty.

## Behaviour

- Plain IPs and numeric prefixes are parsed in Rust. Anything else, such as netmask notation, scope IDs or invalid input, goes through `ipaddress.ip_network(ip, strict=False)`. The accepted input and the `ValueError` messages are therefore the same as `ipaddress`.
- IPv4-mapped IPv6 addresses are formatted as `::ffff:1.2.3.4`, like Python 3.13 and newer do.
- The GIL is released while a policy is built. `render_excluding()` patches the prebuilt list instead of rendering it again, so it stays fast even when the allowlist overlaps the policy.
- `Policy` is immutable, so one instance can be shared between threads.

## Development

You need Rust 1.85 or newer and [uv](https://docs.astral.sh/uv/).

```sh
uv sync --extra test          # creates .venv, builds the extension and installs pytest
uv run pytest tests           # parity tests against the ipaddress reference implementation
cargo test --lib              # Rust unit tests
cargo fmt                     # formats with the settings in rustfmt.toml
cargo clippy --all-targets    # lints, CI fails on any warning
uv run python bench/bench_policy.py   # timings on a production shaped data set
```
