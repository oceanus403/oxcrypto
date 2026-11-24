import json
from pathlib import Path

import pytest
from oxcrypto.xof.ascon_xof128 import ASCON_CXOF128, ASCON_XOF128

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "xof" / "ascon_xof128.json").read_text(
        encoding="utf-8"
    )
)
CXOF_VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "xof" / "ascon_cxof128.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["variant"])
def test_digest(vector):
    algorithm = getattr(ASCON_XOF128, vector["variant"])
    data = bytes.fromhex(vector["input"])
    expected = bytes.fromhex(vector["output"])
    options = {name: bytes.fromhex(value) for name, value in vector["options"].items()}
    assert algorithm.digest(data, len(expected), **options) == expected
    assert (
        algorithm.digest_chunks(iter((data[:1], data[1:])), len(expected), **options)
        == expected
    )


@pytest.mark.parametrize("vector", CXOF_VECTORS, ids=lambda vector: vector["source"])
def test_cxof_digest(vector):
    algorithm = ASCON_CXOF128.ASCON_CXOF128
    data = bytes.fromhex(vector["input"])
    expected = bytes.fromhex(vector["output"])
    customization = bytes.fromhex(vector["options"]["customization"])
    assert (
        algorithm.digest(data, len(expected), customization=customization) == expected
    )
    assert (
        algorithm.digest_chunks(
            iter((data[:1], data[1:])), len(expected), customization=customization
        )
        == expected
    )
    hasher = algorithm.new(customization=customization)
    hasher.update(data)
    assert hasher.finalize().read(len(expected)) == expected


def test_cxof_is_domain_separated_from_xof():
    assert ASCON_CXOF128.ASCON_CXOF128.digest(b"abc", 32) != (
        ASCON_XOF128.ASCON_XOF128.digest(b"abc", 32)
    )


def test_cxof_customization_limit():
    algorithm = ASCON_CXOF128.ASCON_CXOF128
    assert len(algorithm.digest(b"", 32, customization=bytes(256))) == 32
    with pytest.raises(ValueError, match="customization"):
        algorithm.digest(b"", 32, customization=bytes(257))
    with pytest.raises(ValueError, match="customization"):
        algorithm.new(customization=bytes(257))
