import json
from pathlib import Path

import pytest
from oxcrypto.xof.ascon_xof128 import ASCON_XOF128

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "xof" / "ascon_xof128.json").read_text(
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
