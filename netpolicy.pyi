from collections.abc import Iterable
from typing import Self, final

type NetworkItem = str | tuple[str, int]

@final
class Policy:
    """
    The effective set of denied networks after applying allow rules, as the smallest set of networks covering
    them, in numeric order with IPv4 before IPv6.

    Build it once and reuse it for as long as its input does not change. render_excluding() returns the
    comma-separated block list with additional allowed networks removed.

    deny and allow accept IP addresses, CIDR networks, and (ip, cidr) pairs. Any string may contain
    comma-separated networks, also inside an iterable. Raises ValueError for any IP or network
    ipaddress.ip_network(ip, strict=False) does not accept.

    With skip_invalid_deny, invalid deny entries are skipped and listed in skipped instead. Invalid allow
    entries always raise, since skipping one would block addresses that are meant to be allowed.
    """

    def __new__(
        cls,
        deny: NetworkItem | Iterable[NetworkItem] = (),
        allow: NetworkItem | Iterable[NetworkItem] = (),
        *,
        skip_invalid_deny: bool = False,
    ) -> Self: ...
    def render_excluding(self, allowlist: NetworkItem | Iterable[NetworkItem] = ()) -> bytes:
        """
        Returns the policy as a comma-separated block list in ASCII bytes, with the given allowed IPs and
        networks removed. Allowed networks that do not overlap the policy leave the result unchanged.
        """

    @property
    def range_count(self) -> int:
        """The number of stored ranges, before they are summarized into networks."""

    @property
    def skipped(self) -> tuple[tuple[NetworkItem, str], ...]:
        """
        Deny entries skipped by skip_invalid_deny, each with its ValueError message, in input order. A
        comma-separated string contributes the invalid network itself, any other entry is kept as given.
        """
