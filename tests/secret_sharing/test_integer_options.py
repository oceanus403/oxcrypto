import pytest
from oxcrypto.secret_sharing.feldman import FELDMAN
from oxcrypto.secret_sharing.pedersen import PEDERSEN
from oxcrypto.secret_sharing.shamir import SHAMIR

SECRET = bytes(31) + b"\x2a"
OPTIONS = {}
for scheme in (SHAMIR.GF256, FELDMAN.P256, PEDERSEN.P256):
    OPTIONS |= {
        f"{scheme!r}.split(threshold)": lambda n, s=scheme: s.split(
            SECRET, threshold=n, shares=3
        ),
        f"{scheme!r}.split(shares)": lambda n, s=scheme: s.split(
            SECRET, threshold=2, shares=n
        ),
    }


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
