import json
import pickle
from pathlib import Path

import pytest
from oxcrypto import InvalidTag
from oxcrypto.hash.bao import BAO
from oxcrypto.hash.blake3 import BLAKE3

# Upstream Bao vectors: https://github.com/oconnor663/bao/blob/0.13.1/tests/test_vectors.json
VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "hash" / "bao.json").read_text(
        encoding="utf-8"
    )
)
ALGORITHM = BAO.BAO


def make_input(length: int) -> bytes:
    """Upstream input: little-endian u32 counters starting at 1, truncated to length."""
    words = b"".join(i.to_bytes(4, "little") for i in range(1, length // 4 + 2))
    return words[:length]


def corrupt(data: bytes, offset: int) -> bytes:
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1 :]


def blake3(data: bytes) -> str:
    return BLAKE3.BLAKE3.digest(data).hex()


@pytest.mark.parametrize("case", VECTORS["hash"], ids=lambda c: str(c["input_len"]))
def test_hash(case):
    data = make_input(case["input_len"])
    assert ALGORITHM.encode(data)[1].hex() == case["bao_hash"]
    assert ALGORITHM.outboard(data)[1].hex() == case["bao_hash"]
    assert blake3(data) == case["bao_hash"]


@pytest.mark.parametrize("case", VECTORS["encode"], ids=lambda c: str(c["input_len"]))
def test_encode(case):
    data = make_input(case["input_len"])
    encoded, root = ALGORITHM.encode(data)
    assert root.hex() == case["bao_hash"]
    assert len(encoded) == case["output_len"]
    assert blake3(encoded) == case["encoded_blake3"]
    assert ALGORITHM.decode(encoded, root) == data
    assert ALGORITHM.decode(encoded + b"trailing", root) == data
    for offset in case["corruptions"]:
        with pytest.raises(InvalidTag):
            ALGORITHM.decode(corrupt(encoded, offset), root)
    with pytest.raises(InvalidTag):
        ALGORITHM.decode(encoded, corrupt(root, 0))


@pytest.mark.parametrize("case", VECTORS["outboard"], ids=lambda c: str(c["input_len"]))
def test_outboard(case):
    data = make_input(case["input_len"])
    outboard, root = ALGORITHM.outboard(data)
    assert root.hex() == case["bao_hash"]
    assert len(outboard) == case["output_len"]
    assert blake3(outboard) == case["encoded_blake3"]
    assert ALGORITHM.decode_outboard(data, outboard, root) == data
    with pytest.raises(InvalidTag, match="longer"):
        ALGORITHM.decode_outboard(data + b"x", outboard, root)
    for offset in case["outboard_corruptions"]:
        with pytest.raises(InvalidTag):
            ALGORITHM.decode_outboard(data, corrupt(outboard, offset), root)
    for offset in case["input_corruptions"]:
        with pytest.raises(InvalidTag):
            ALGORITHM.decode_outboard(corrupt(data, offset), outboard, root)


@pytest.mark.parametrize("case", VECTORS["slice"], ids=lambda c: str(c["input_len"]))
def test_slice(case):
    data = make_input(case["input_len"])
    encoded, root = ALGORITHM.encode(data)
    outboard, _ = ALGORITHM.outboard(data)
    for vector in case["slices"]:
        start, length = vector["start"], vector["len"]
        options = {"start": start, "length": length}
        piece = ALGORITHM.extract_slice(encoded, **options)
        assert len(piece) == vector["output_len"]
        assert blake3(piece) == vector["output_blake3"]
        assert ALGORITHM.extract_slice_outboard(data, outboard, **options) == piece
        assert ALGORITHM.decode_slice(piece, root, **options) == data[start:][:length]
        with pytest.raises(InvalidTag):
            ALGORITHM.decode_slice(piece, corrupt(root, 0), **options)
        for offset in vector["corruptions"]:
            with pytest.raises(InvalidTag):
                ALGORITHM.decode_slice(corrupt(piece, offset), root, **options)


def test_truncated():
    encoded, root = ALGORITHM.encode(make_input(2049))
    with pytest.raises(InvalidTag):
        ALGORITHM.decode(encoded[:-1], root)
    with pytest.raises(ValueError):
        ALGORITHM.extract_slice(encoded[:-1], start=2048, length=1)


def test_invalid_hash_length():
    encoded, root = ALGORITHM.encode(b"hello")
    with pytest.raises(ValueError, match="32 bytes"):
        ALGORITHM.decode(encoded, root[:31])


def test_types():
    with pytest.raises(TypeError):
        ALGORITHM.encode("hello")
    encoded, root = ALGORITHM.encode(b"hello")
    with pytest.raises(TypeError):
        ALGORITHM.extract_slice(encoded, 0, 5)
    with pytest.raises(TypeError):
        ALGORITHM.decode(encoded, hash=root)


@pytest.mark.parametrize("case", VECTORS["encode"], ids=lambda c: str(c["input_len"]))
@pytest.mark.parametrize("outboard", [False, True])
def test_encoder(case, outboard):
    data = make_input(case["input_len"])
    encoder = ALGORITHM.new(outboard=outboard)
    for start in range(0, len(data), 1000):
        encoder.update(data[start : start + 1000])
    expected = ALGORITHM.outboard(data) if outboard else ALGORITHM.encode(data)
    assert encoder.finalize() == expected


def test_encoder_state():
    encoder = ALGORITHM.new()
    encoder.update(b"hel")
    fork = encoder.copy()
    encoder.update(b"lo")
    fork.update(b"p")
    assert encoder.finalize() == ALGORITHM.encode(b"hello")
    assert fork.finalize() == ALGORITHM.encode(b"help")
    with pytest.raises(ValueError, match="finalized"):
        encoder.update(b"x")
    with pytest.raises(ValueError, match="finalized"):
        encoder.finalize()
    encoder.reset()
    assert encoder.finalize() == ALGORITHM.encode(b"")
    outboard = ALGORITHM.new(outboard=True)
    outboard.update(b"hello")
    outboard.reset()
    outboard.update(b"help")
    assert outboard.finalize() == ALGORITHM.outboard(b"help")


def test_encoder_types():
    with pytest.raises(TypeError):
        ALGORITHM.new().update("hello")
    with pytest.raises(TypeError):
        ALGORITHM.new(True)
    with pytest.raises(TypeError):
        pickle.dumps(ALGORITHM.new())
