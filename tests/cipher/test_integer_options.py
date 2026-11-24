import pytest
from oxcrypto.cipher.aes import AES
from oxcrypto.cipher.ctr import CTR

OPTIONS = {
    "SeekableContext.seek(offset)": lambda n: CTR.CTR128BE.encryptor(
        bytes(16), cipher=AES.AES128, iv=bytes(16)
    ).seek(n),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
