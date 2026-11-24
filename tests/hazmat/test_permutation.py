"""Permutation vectors.

Sources: XKCP KeccakF-*-IntermediateValues.txt (via RustCrypto sponges keccak 0.2.2
tests), RustCrypto sponges ascon 0.5.0 tests, and STB 34.101.77-2020 Table A.2 (via
RustCrypto sponges bash-f 0.1.0 tests). Keccak-p rounds are cross-checked against
SHAKE128 and TurboSHAKE128 (RFC 9861).
"""

import json
from pathlib import Path

import pytest
from oxcrypto.hazmat.permutation.ascon import ASCON
from oxcrypto.hazmat.permutation.bash_f import BASH_F
from oxcrypto.hazmat.permutation.keccak import KECCAK
from oxcrypto.xof.shake import SHAKE
from oxcrypto.xof.turboshake import TURBOSHAKE

DATA = Path(__file__).parents[1] / "data" / "hazmat"


def load(name):
    return json.loads((DATA / f"{name}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", load("keccak"), ids=lambda vector: vector["variant"])
def test_keccak_f(vector):
    algorithm = getattr(KECCAK, vector["variant"])
    state = bytes.fromhex(vector["state"])
    expected = bytes.fromhex(vector["output"])
    assert algorithm.permute(state) == expected
    assert state == bytes.fromhex(vector["state"])


@pytest.mark.parametrize(
    ("permutation", "rounds"), [(SHAKE.SHAKE128, 24), (TURBOSHAKE.TURBOSHAKE128, 12)]
)
def test_keccak_p_rounds_match_sponge(permutation, rounds):
    # One-block sponge over the empty message with rate 168 and the default domain byte.
    state = bytearray(200)
    state[0] ^= 0x1F
    state[167] ^= 0x80
    output = KECCAK.KECCAK_F1600.permute(bytes(state), rounds=rounds)
    assert output[:168] == permutation.digest(b"", 168)


@pytest.mark.parametrize(
    ("algorithm", "size", "maximum"),
    [
        (KECCAK.KECCAK_F200, 25, 18),
        (KECCAK.KECCAK_F400, 50, 20),
        (KECCAK.KECCAK_F800, 100, 22),
        (KECCAK.KECCAK_F1600, 200, 24),
        (ASCON.ASCON, 40, 12),
    ],
)
def test_rounds(algorithm, size, maximum):
    state = bytes(range(size))
    assert algorithm.permute(state, rounds=maximum) == algorithm.permute(state)
    outputs = {
        algorithm.permute(state, rounds=rounds) for rounds in range(1, maximum + 1)
    }
    assert len(outputs) == maximum
    for rounds in (0, -1, maximum + 1):
        with pytest.raises(ValueError):
            algorithm.permute(state, rounds=rounds)
    with pytest.raises(TypeError):
        algorithm.permute(state, maximum)


@pytest.mark.parametrize(
    "vector", load("ascon"), ids=lambda vector: str(vector["rounds"])
)
def test_ascon(vector):
    state = bytes.fromhex(vector["state"])
    assert ASCON.ASCON.permute(state, rounds=vector["rounds"]) == bytes.fromhex(
        vector["output"]
    )


@pytest.mark.parametrize("vector", load("bash_f"))
def test_bash_f(vector):
    state = bytes.fromhex(vector["state"])
    assert BASH_F.BASH_F.permute(state) == bytes.fromhex(vector["output"])


@pytest.mark.parametrize(
    ("algorithm", "size"),
    [
        (KECCAK.KECCAK_F200, 25),
        (KECCAK.KECCAK_F400, 50),
        (KECCAK.KECCAK_F800, 100),
        (KECCAK.KECCAK_F1600, 200),
        (ASCON.ASCON, 40),
        (BASH_F.BASH_F, 192),
    ],
)
def test_state_length(algorithm, size):
    for length in (0, size - 1, size + 1):
        with pytest.raises(ValueError):
            algorithm.permute(bytes(length))
    with pytest.raises(TypeError):
        algorithm.permute(bytearray(size))
