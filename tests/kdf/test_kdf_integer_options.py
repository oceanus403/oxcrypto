import pytest
from oxcrypto.kdf.ansi_x963_kdf import ANSI_X963_KDF
from oxcrypto.kdf.bake_kdf import BAKE_KDF, BELT_KEYREP
from oxcrypto.kdf.hkdf import HKDF
from oxcrypto.kdf.kbkdf import KBKDF
from oxcrypto.kdf.one_step_kdf import ONE_STEP_KDF

KEY = bytes(32)
OPTIONS = {
    "HKDF.expand(length)": lambda n: HKDF.SHA256.expand(KEY, length=n),
    "HKDF.derive(length)": lambda n: HKDF.SHA256.derive(KEY, length=n),
    "ONE_STEP_KDF.derive(length)": lambda n: ONE_STEP_KDF.SHA256.derive(KEY, length=n),
    "ANSI_X963_KDF.derive(length)": lambda n: ANSI_X963_KDF.SHA256.derive(
        KEY, length=n
    ),
    "BAKE_KDF.derive(number)": lambda n: BAKE_KDF.BAKE_KDF.derive(KEY, number=n),
    "BELT_KEYREP.derive(length)": lambda n: BELT_KEYREP.BELT_KEYREP.derive(
        KEY, level=bytes(12), header=bytes(16), length=n
    ),
}
for mode in ("counter", "feedback", "double_pipeline"):
    OPTIONS |= {
        f"KBKDF.{mode}(length)": lambda n, m=mode: getattr(KBKDF.HMAC_SHA256, m).derive(
            KEY, length=n
        ),
        f"KBKDF.{mode}(counter_bits)": lambda n, m=mode: getattr(
            KBKDF.HMAC_SHA256, m
        ).derive(KEY, length=32, counter_bits=n),
    }
# BAKE_KDF numbers are 128-bit, so 2**64 is in range.
TOO_LARGE = {"BAKE_KDF.derive(number)": 2**128}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    if value > 0:
        value = TOO_LARGE.get(name, value)
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
