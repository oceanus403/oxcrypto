"""Prime-order group vectors.

Sources: RFC 9496 appendices A.1-A.3 (ristretto255) and B.1-B.3 (decaf448).
"""

import json
from pathlib import Path

import pytest
from oxcrypto.hazmat.group.decaf448 import DECAF448
from oxcrypto.hazmat.group.ristretto255 import RISTRETTO255

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "hazmat" / "rfc9496.json").read_text(
        encoding="utf-8"
    )
)
# (group, vectors, scalar size, group order)
GROUPS = [
    (
        RISTRETTO255.RISTRETTO255,
        VECTORS["ristretto255"],
        32,
        2**252 + 27742317777372353535851937790883648493,
    ),
    (
        DECAF448.DECAF448,
        VECTORS["decaf448"],
        56,
        2**446 - 13818066809895115352007386748515426880336692474882178609894547503885,
    ),
]
IDS = ["ristretto255", "decaf448"]


def scalar(value, size):
    return value.to_bytes(size, "little")


@pytest.mark.parametrize(("group", "vectors", "size", "order"), GROUPS, ids=IDS)
def test_multiples_of_generator(group, vectors, size, order):
    multiples = [bytes.fromhex(m) for m in vectors["multiples"]]
    generator = multiples[1]
    for i, expected in enumerate(multiples):
        assert group.multiply_base(scalar(i, size)) == expected
        assert group.multiply(generator, scalar(i, size)) == expected
        if i:
            assert group.add(multiples[i - 1], generator) == expected
            assert group.subtract(expected, generator) == multiples[i - 1]
    assert group.add(generator, group.negate(generator)) == multiples[0]
    assert group.multiply_base(scalar(order - 1, size)) == group.negate(generator)


@pytest.mark.parametrize(("group", "vectors", "size", "order"), GROUPS, ids=IDS)
def test_invalid_encodings(group, vectors, size, order):
    generator = bytes.fromhex(vectors["multiples"][1])
    for encoding in vectors["invalid"]:
        with pytest.raises(ValueError):
            group.negate(bytes.fromhex(encoding))
        with pytest.raises(ValueError):
            group.add(generator, bytes.fromhex(encoding))
    with pytest.raises(ValueError):
        group.negate(generator[:-1])


@pytest.mark.parametrize(("group", "vectors", "size", "order"), GROUPS, ids=IDS)
def test_from_uniform_bytes(group, vectors, size, order):
    for vector in vectors["from_uniform_bytes"]:
        assert (
            group.from_uniform_bytes(bytes.fromhex(vector["input"])).hex()
            == vector["output"]
        )
    with pytest.raises(ValueError):
        group.from_uniform_bytes(bytes(2 * size - 1))


@pytest.mark.parametrize(("group", "vectors", "size", "order"), GROUPS, ids=IDS)
def test_scalars(group, vectors, size, order):
    generator = bytes.fromhex(vectors["multiples"][1])
    wide = (order + 5).to_bytes(2 * size, "little")
    assert group.reduce_scalar(wide) == scalar(5, size)
    assert group.reduce_scalar(bytes([0xFF]) * 2 * size) == scalar(
        (2 ** (16 * size) - 1) % order, size
    )
    for bad in (scalar(order, size), bytes([0xFF]) * size, bytes(size + 1)):
        with pytest.raises(ValueError):
            group.multiply_base(bad)
        with pytest.raises(ValueError):
            group.multiply(generator, bad)
    with pytest.raises(ValueError):
        group.reduce_scalar(bytes(size))
    with pytest.raises(TypeError):
        group.multiply_base(bytearray(size))
    with pytest.raises(TypeError):
        group.add(generator, generator.hex())
