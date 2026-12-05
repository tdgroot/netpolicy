"""
Invalid input must raise the same errors as ipaddress.
"""

import pytest

from netpolicy import Policy

from reference import reference_policy


@pytest.mark.parametrize(
    ("deny", "allow"),
    [
        (["1.2.3.4", "nope"], []),
        ([("1.2.3.4", 33)], []),
        ([], [("1.2.3.4", -1)]),
    ],
)
def test_invalid_input_raises_ipaddress_error(deny, allow) -> None:
    with pytest.raises(ValueError) as rust_error:
        Policy(deny=deny, allow=allow)
    with pytest.raises(ValueError) as reference_error:
        reference_policy(deny, allow)
    assert str(rust_error.value) == str(reference_error.value)


def test_invalid_allowed_ip_raises_ipaddress_error() -> None:
    with pytest.raises(ValueError, match="does not appear to be an IPv4 or IPv6 network"):
        Policy(deny=["1.2.3.4"]).render_excluding(["1.2.3.999"]).decode()


def test_network_items_must_be_strings_or_pairs() -> None:
    with pytest.raises(TypeError, match="expected an"):
        Policy(deny=[("1.2.3.4",)])
