import pytest
from oxcrypto.threshold.frost import FROST

SUITE = FROST.RISTRETTO255
OPTIONS = {
    "FROST.generate_with_dealer(min_signers)": lambda n: SUITE.generate_with_dealer(
        min_signers=n, max_signers=3
    ),
    "FROST.generate_with_dealer(max_signers)": lambda n: SUITE.generate_with_dealer(
        min_signers=2, max_signers=n
    ),
    "FROST.dkg_part1(identifier)": lambda n: SUITE.dkg_part1(
        n, min_signers=2, max_signers=3
    ),
    "FROST.dkg_part1(min_signers)": lambda n: SUITE.dkg_part1(
        1, min_signers=n, max_signers=3
    ),
    "FROST.dkg_part1(max_signers)": lambda n: SUITE.dkg_part1(
        1, min_signers=2, max_signers=n
    ),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
