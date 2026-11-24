import pytest
from oxcrypto.hazmat.permutation.ascon import ASCON
from oxcrypto.hazmat.permutation.keccak import KECCAK

OPTIONS = {
    "ASCON.permute(rounds)": lambda n: ASCON.ASCON.permute(bytes(40), rounds=n),
    "KECCAK.permute(rounds)": lambda n: KECCAK.KECCAK_F1600.permute(
        bytes(200), rounds=n
    ),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
