import copy
import json
import pickle
import threading
from pathlib import Path

import pytest
from oxcrypto.random.chacha import CHACHA

# 256-bit key cases of draft-strombergson-chacha-test-vectors-01, the stream is
# the 64-bit IV read as little-endian.
# https://datatracker.ietf.org/doc/html/draft-strombergson-chacha-test-vectors-01
VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "random" / "chacha.json").read_text(
        encoding="utf-8"
    )
)
SEED = bytes(range(32))


@pytest.mark.parametrize(
    "vector", VECTORS, ids=lambda v: f"{v['algorithm']}-{v['case']}"
)
def test_vectors(vector):
    algorithm = getattr(CHACHA, vector["algorithm"])
    seed = bytes.fromhex(vector["seed_hex"])
    expected = bytes.fromhex(vector["output_hex"])
    assert algorithm.new(seed, stream=vector["stream"]).bytes(len(expected)) == expected

    rng = algorithm.new(seed, stream=vector["stream"])
    buffer = bytearray(len(expected))
    rng.fill(memoryview(buffer)[:64])
    rng.fill(memoryview(buffer)[64:])
    assert buffer == expected


@pytest.mark.parametrize(
    "algorithm", [CHACHA.CHACHA8, CHACHA.CHACHA12, CHACHA.CHACHA20]
)
def test_deterministic_and_separated(algorithm):
    first = algorithm.new(SEED).bytes(64)
    assert first == algorithm.new(SEED, stream=0).bytes(64)
    assert first != algorithm.new(SEED, stream=1).bytes(64)


def test_rounds_differ():
    outputs = {
        algorithm.new(SEED).bytes(64)
        for algorithm in (CHACHA.CHACHA8, CHACHA.CHACHA12, CHACHA.CHACHA20)
    }
    assert len(outputs) == 3


def test_partial_words_are_discarded():
    whole = CHACHA.CHACHA20.new(SEED).bytes(8)
    rng = CHACHA.CHACHA20.new(SEED)
    assert rng.bytes(3) + rng.bytes(4) == whole[:3] + whole[4:8]
    assert rng.bytes(0) == b""


def test_invalid_parameters():
    with pytest.raises(ValueError):
        CHACHA.CHACHA20.new(bytes(31))
    for stream in (-1, 1 << 64):
        with pytest.raises(ValueError):
            CHACHA.CHACHA20.new(SEED, stream=stream)
    with pytest.raises(ValueError):
        CHACHA.CHACHA20.new(SEED).bytes(-1)


def test_wrong_types():
    rng = CHACHA.CHACHA20.new(SEED)
    with pytest.raises(TypeError):
        CHACHA.CHACHA20.new(bytearray(SEED))
    with pytest.raises(TypeError):
        CHACHA.CHACHA20.new(SEED, 1)
    with pytest.raises(TypeError):
        CHACHA.CHACHA20.new(SEED, stream="1")
    with pytest.raises(TypeError):
        rng.bytes("8")
    with pytest.raises(TypeError):
        rng.fill(bytes(8))


def test_state_is_not_copyable():
    rng = CHACHA.CHACHA20.new(SEED)
    for operation in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            operation(rng)
    assert SEED.hex() not in repr(rng)


def test_threads_share_one_stream():
    rng = CHACHA.CHACHA20.new(SEED)
    chunks = []
    threads = [
        threading.Thread(target=lambda: chunks.extend(rng.bytes(64) for _ in range(16)))
        for _ in range(4)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    expected = CHACHA.CHACHA20.new(SEED).bytes(64 * 64)
    assert sorted(chunks) == sorted(
        expected[i : i + 64] for i in range(0, len(expected), 64)
    )
