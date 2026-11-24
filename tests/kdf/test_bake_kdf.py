import json
from pathlib import Path

import pytest
from oxcrypto.kdf.bake_kdf import BAKE_KDF, BELT_KEYREP

# STB 34.101.66-2014 and STB 34.101.31-2020 vectors, as used by RustCrypto bake-kdf.
VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "kdf" / "bake_kdf.json").read_text(
        encoding="utf-8"
    )
)
KEY = bytes(32)
LEVEL = bytes(12)
HEADER = bytes(16)


@pytest.mark.parametrize("vector", VECTORS["bake_kdf"], ids=lambda v: str(v["number"]))
def test_bake_kdf(vector):
    actual = BAKE_KDF.BAKE_KDF.derive(
        bytes.fromhex(vector["secret"]),
        info=bytes.fromhex(vector["info"]),
        number=vector["number"],
    )
    assert actual == bytes.fromhex(vector["key"])


def test_bake_kdf_defaults_and_number_range():
    derive = BAKE_KDF.BAKE_KDF.derive
    assert derive(b"secret") == derive(b"secret", info=b"", number=0)
    assert len(derive(b"secret", number=2**128 - 1)) == 32
    for number in (-1, 2**128):
        with pytest.raises(ValueError, match="number"):
            derive(b"secret", number=number)
    with pytest.raises(TypeError):
        derive(b"secret", b"info")
    with pytest.raises(TypeError):
        derive(b"secret", number=1.0)
    with pytest.raises(TypeError):
        derive(b"secret", number=None)
    with pytest.raises(TypeError):
        derive("secret")


@pytest.mark.parametrize(
    "vector", VECTORS["belt_keyrep"], ids=lambda v: str(len(v["output"]) // 2)
)
def test_belt_keyrep(vector):
    expected = bytes.fromhex(vector["output"])
    actual = BELT_KEYREP.BELT_KEYREP.derive(
        bytes.fromhex(vector["key"]),
        level=bytes.fromhex(vector["level"]),
        header=bytes.fromhex(vector["header"]),
        length=len(expected),
    )
    assert actual == expected


@pytest.mark.parametrize(
    ("key", "length"), [(16, 16), (24, 16), (24, 24), (32, 16), (32, 24), (32, 32)]
)
def test_belt_keyrep_sizes(key, length):
    output = BELT_KEYREP.BELT_KEYREP.derive(
        bytes(key), level=LEVEL, header=HEADER, length=length
    )
    assert len(output) == length


def test_belt_keyrep_invalid_parameters():
    derive = BELT_KEYREP.BELT_KEYREP.derive
    for key, length in ((16, 24), (24, 32), (32, 8), (32, -1), (32, 33), (32, 2**128)):
        with pytest.raises(ValueError, match="length"):
            derive(bytes(key), level=LEVEL, header=HEADER, length=length)
    with pytest.raises(ValueError, match="key"):
        derive(bytes(20), level=LEVEL, header=HEADER, length=16)
    with pytest.raises(ValueError, match="level"):
        derive(KEY, level=bytes(11), header=HEADER, length=32)
    with pytest.raises(ValueError, match="header"):
        derive(KEY, level=LEVEL, header=bytes(17), length=32)
    with pytest.raises(TypeError):
        derive(KEY, LEVEL, HEADER, 32)
    with pytest.raises(TypeError):
        derive(KEY, level=LEVEL, header=HEADER)
    with pytest.raises(TypeError):
        derive("key", level=LEVEL, header=HEADER, length=32)
