"""
skip_invalid_deny skips bad deny entries without touching anything else.
"""

import random

import pytest

from netpolicy import Policy

from reference import INVALID_ITEMS, dense_dataset, ipaddress_error, reference_policy


def test_skip_invalid_deny_in_comma_separated_string() -> None:
    policy = Policy(deny="1.2.3.4,nope,,5.6.7.8/33,10.0.0.0/24", skip_invalid_deny=True)
    assert policy.render_excluding().decode() == "1.2.3.4,10.0.0.0/24"
    assert policy.skipped == (
        ("nope", ipaddress_error("nope")),
        ("5.6.7.8/33", ipaddress_error("5.6.7.8/33")),
    )


def test_skip_invalid_deny_keeps_entries_as_given() -> None:
    policy = Policy(deny=[("9.9.9.0", 24), ("1.1.1.1", 99), "1.2.3.999", "1.2.3.4"], skip_invalid_deny=True)
    assert policy.render_excluding().decode() == "1.2.3.4,9.9.9.0/24"
    assert policy.skipped == (
        (("1.1.1.1", 99), ipaddress_error(("1.1.1.1", 99))),
        ("1.2.3.999", ipaddress_error("1.2.3.999")),
    )
    single = Policy(deny=("1.1.1.1", 99), skip_invalid_deny=True)
    assert single.render_excluding().decode() == ""
    assert single.skipped == ((("1.1.1.1", 99), ipaddress_error(("1.1.1.1", 99))),)


def test_skip_invalid_deny_skips_nothing_else() -> None:
    assert Policy(deny=["1.2.3.4"]).skipped == ()
    with pytest.raises(ValueError, match="does not appear to be"):
        Policy(deny=["1.2.3.4"], allow=["nope"], skip_invalid_deny=True)
    with pytest.raises(TypeError, match="expected an"):
        Policy(deny=[("1.2.3.4",)], skip_invalid_deny=True)
    policy = Policy(deny=["1.2.3.4"], skip_invalid_deny=True)
    with pytest.raises(ValueError, match="does not appear to be"):
        policy.render_excluding(["nope"]).decode()


@pytest.mark.parametrize("seed", range(300))
def test_skip_invalid_deny_matches_reference_without_invalid_entries(seed: int) -> None:
    ips, deny, allow, allowlists = dense_dataset(seed)
    rng = random.Random(seed)
    valid = [*ips, *deny]
    invalid = rng.sample(INVALID_ITEMS, rng.randrange(1, 6))
    deny_items = [*valid, *invalid]
    rng.shuffle(deny_items)
    policy = Policy(deny=deny_items, allow=[*allow], skip_invalid_deny=True)
    assert policy.skipped == tuple((item, ipaddress_error(item)) for item in deny_items if item in invalid)
    for allowed in allowlists:
        assert policy.render_excluding(allowed).decode() == reference_policy(valid, [*allow, *allowed])


def test_skip_invalid_deny_in_comma_separated_list_item() -> None:
    policy = Policy(deny=["1.2.3.4,nope", "10.0.0.0/8,", "5.6.7.8/33"], skip_invalid_deny=True)
    assert policy.render_excluding().decode() == "1.2.3.4,10.0.0.0/8"
    assert policy.skipped == (("nope", ipaddress_error("nope")), ("5.6.7.8/33", ipaddress_error("5.6.7.8/33")))
