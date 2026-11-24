import json
from pathlib import Path

import pytest
from oxcrypto.xof.tuple_hash import TUPLE_HASH

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "xof" / "tuple_hash.json").read_text(
        encoding="utf-8"
    )
)
VARIANTS = [
    TUPLE_HASH.TUPLE_HASH128,
    TUPLE_HASH.TUPLE_HASH256,
    TUPLE_HASH.TUPLE_HASH_XOF128,
    TUPLE_HASH.TUPLE_HASH_XOF256,
]


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["source"])
def test_digest(vector):
    algorithm = getattr(TUPLE_HASH, vector["variant"])
    items = [bytes.fromhex(item) for item in vector["tuple"]]
    expected = bytes.fromhex(vector["output"])
    customization = bytes.fromhex(vector["customization"])
    assert algorithm.digest(items, len(expected), customization=customization) == (
        expected
    )
    assert (
        algorithm.digest(iter(items), len(expected), customization=customization)
        == expected
    )


@pytest.mark.parametrize("algorithm", VARIANTS)
def test_item_boundaries(algorithm):
    assert algorithm.digest([b"ab", b"c"], 32) != algorithm.digest([b"a", b"bc"], 32)
    assert algorithm.digest([b"abc"], 32) != algorithm.digest([b"abc", b""], 32)
    assert len(algorithm.digest([], 0)) == 0


def test_fixed_output_depends_on_length():
    short = TUPLE_HASH.TUPLE_HASH128.digest([b"abc"], 16)
    assert TUPLE_HASH.TUPLE_HASH128.digest([b"abc"], 32)[:16] != short
    xof = TUPLE_HASH.TUPLE_HASH_XOF128.digest([b"abc"], 16)
    assert TUPLE_HASH.TUPLE_HASH_XOF128.digest([b"abc"], 32)[:16] == xof


@pytest.mark.parametrize("algorithm", VARIANTS)
def test_invalid_arguments(algorithm):
    with pytest.raises(ValueError):
        algorithm.digest([b"abc"], -1)
    with pytest.raises(TypeError):
        algorithm.digest([b"abc", "text"], 32)
    for items in (b"abc", b"", bytearray(), ""):
        with pytest.raises(TypeError):
            algorithm.digest(items, 32)
    with pytest.raises(TypeError):
        algorithm.digest([b"abc"], 32, customization="text")
