import pytest
from oxcrypto.stream.chacha20 import CHACHA
from oxcrypto.stream.salsa20 import SALSA

# CHACHA20 has a 32-bit block counter, so offset 2**64 is past its keystream.
OPTIONS = {
    "CHACHA.apply_keystream(counter)": lambda n: CHACHA.CHACHA20.apply_keystream(
        bytes(32), bytes(12), b"", counter=n
    ),
    "CHACHA.new(counter)": lambda n: CHACHA.CHACHA20.new(
        bytes(32), bytes(12), counter=n
    ),
    "ChaChaCipher.seek(offset)": lambda n: CHACHA.CHACHA20.new(
        bytes(32), bytes(12)
    ).seek(n),
    "SALSA.apply_keystream(counter)": lambda n: SALSA.SALSA20.apply_keystream(
        bytes(32), bytes(8), b"", counter=n
    ),
    "SALSA.new(counter)": lambda n: SALSA.SALSA20.new(bytes(32), bytes(8), counter=n),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    with pytest.raises(ValueError):
        OPTIONS[name](value)
