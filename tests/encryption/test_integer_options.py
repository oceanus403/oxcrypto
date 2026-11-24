import pytest
from oxcrypto.encryption.rsa import RSA

OPTIONS = {
    "RSA.generate(bits)": lambda n: RSA.generate(bits=n),
    "RSA.generate(public_exponent)": lambda n: RSA.generate(public_exponent=n),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
