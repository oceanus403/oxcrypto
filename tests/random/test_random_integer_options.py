import oxcrypto.random
import pytest
from oxcrypto.random.chacha import CHACHA

OPTIONS = {
    "bytes(n)": oxcrypto.random.bytes,
    "CHACHA.new(stream)": lambda n: CHACHA.CHACHA20.new(bytes(32), stream=n),
    "ChaChaRNG.bytes(n)": lambda n: CHACHA.CHACHA20.new(bytes(32)).bytes(n),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
