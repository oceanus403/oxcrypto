"""Known-answer tests for oxcrypto.universal_hash.

Each vector records its source: RFC 8439 section 2.5.2 and NaCl (Poly1305),
RFC 8452 Appendix A (GHASH, POLYVAL), and the McGrew-Viega GCM specification
test case 2 (GHASH). Additional Poly1305 vectors are cross-checked against
pyca/cryptography (OpenSSL).
"""

import json
from pathlib import Path

import oxcrypto
import pytest
from oxcrypto.universal_hash.ghash import GHASH
from oxcrypto.universal_hash.poly1305 import POLY1305
from oxcrypto.universal_hash.polyval import POLYVAL

DATA = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "universal_hash"
    / "universal_hash.json"
)
SELECTORS = {"GHASH": GHASH, "POLY1305": POLY1305, "POLYVAL": POLYVAL}
VECTORS = [
    pytest.param(vector, id=f"{vector['algorithm']}-{index}")
    for index, vector in enumerate(json.loads(DATA.read_text(encoding="utf-8")))
]


@pytest.mark.parametrize("vector", VECTORS)
def test_vector(vector):
    algorithm = getattr(SELECTORS[vector["algorithm"]], vector["algorithm"])
    key, message, tag = (
        bytes.fromhex(vector[field]) for field in ("key", "message", "tag")
    )

    assert algorithm.mac(key, message) == tag
    algorithm.verify_or_raise(key, message, tag)
    assert algorithm.verify(key, message, tag) is True
    assert algorithm.verify(key, message, bytes([tag[0] ^ 1]) + tag[1:]) is False

    for size in (1, 5, 16, 17):
        state = algorithm.new(key)
        for start in range(0, len(message), size):
            state.update(message[start : start + size])
        assert state.copy().finalize() == tag
        state.verify_or_raise(tag)

    with pytest.raises(oxcrypto.InvalidTag):
        algorithm.verify_or_raise(key, message, bytes([tag[0] ^ 1]) + tag[1:])


@pytest.mark.parametrize("algorithm", [GHASH.GHASH, POLYVAL.POLYVAL])
def test_partial_block_is_zero_padded(algorithm):
    key = algorithm.generate_key()
    assert algorithm.mac(key, b"abc") == algorithm.mac(key, b"abc" + bytes(13))
    assert algorithm.mac(key, b"") == bytes(16)


def test_poly1305_is_not_zero_padded():
    key = POLY1305.POLY1305.generate_key()
    assert POLY1305.POLY1305.mac(key, b"abc") != POLY1305.POLY1305.mac(
        key, b"abc" + bytes(13)
    )
