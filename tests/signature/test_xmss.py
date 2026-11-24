"""XMSS and XMSS^MT tests.

NIST ACVP publishes no XMSS vectors and the `xmss` crate ships none, so these
are round-trip, state and negative tests.
"""

import copy
import pickle

import pytest
from oxcrypto.signature.xmss import XMSS, XMSSPrivateKey, XMSSPublicKey

# Height 10 single-tree sets and the cheapest multi-tree sets (subtree height 5).
CHEAP = [
    name
    for name in dir(XMSS)
    if name.startswith("XMSS") and ("_10_" in name or "_60_12_" in name)
]


@pytest.fixture(scope="module")
def key():
    return XMSS.XMSSMT_SHAKE256_60_12_256.generate()


@pytest.mark.parametrize("name", CHEAP)
def test_sign_and_verify(name):
    algorithm = getattr(XMSS, name)
    key = algorithm.generate()
    public = key.public_key()
    assert isinstance(key, XMSSPrivateKey)
    assert isinstance(public, XMSSPublicKey)
    assert key.algorithm == algorithm
    assert public.algorithm == algorithm
    signature = key.sign(b"message")
    assert public.verify(signature, b"message") is True
    assert public.verify(signature, b"other") is False
    assert public.verify(signature[:-1], b"message") is False
    assert algorithm.load_private_key(key.to_bytes()) == key
    assert algorithm.load_public_key(public.to_bytes()) == public


def test_state_advances_before_return(key):
    algorithm = key.algorithm
    remaining = key.remaining
    before = key.to_bytes()
    first = key.sign(b"m")
    assert key.remaining == remaining - 1
    assert key.to_bytes() != before
    restored = algorithm.load_private_key(key.to_bytes())
    second = restored.sign(b"m")
    assert second != first
    assert restored.remaining == remaining - 2
    public = key.public_key()
    assert public.verify(first, b"m") and public.verify(second, b"m")


def test_exhausted_keys_compare_by_public_key():
    algorithm = XMSS.XMSS_SHA2_10_256
    keys = []
    for _ in range(2):
        state = bytearray(algorithm.generate().to_bytes())
        state[4:8] = (1023).to_bytes(4, "big")
        keys.append(algorithm.load_private_key(bytes(state)))
        keys[-1].sign(b"m")
    assert keys[0] != keys[1]


def test_remaining_and_exhaustion():
    algorithm = XMSS.XMSS_SHA2_10_256
    key = algorithm.generate()
    assert key.remaining == 1024
    state = bytearray(key.to_bytes())
    state[4:8] = (1023).to_bytes(4, "big")
    last = algorithm.load_private_key(bytes(state))
    assert last.remaining == 1
    final = last.sign(b"m")
    assert last.remaining == 0
    assert last.public_key() == key.public_key()
    assert last.public_key().verify(final, b"m")
    with pytest.raises(ValueError):
        last.sign(b"m")
    exhausted = algorithm.load_private_key(last.to_bytes())
    assert exhausted.remaining == 0
    with pytest.raises(ValueError):
        exhausted.public_key()


def test_multi_tree_exhaustion():
    algorithm = XMSS.XMSSMT_SHAKE256_60_12_256
    state = bytearray(algorithm.generate().to_bytes())
    state[4:12] = (2**60 - 1).to_bytes(8, "big")
    last = algorithm.load_private_key(bytes(state))
    assert last.remaining == 1
    last.sign(b"m")
    assert last.remaining == 0
    with pytest.raises(ValueError):
        last.sign(b"m")


def test_blocked_parameter_sets():
    # Height-40 XMSS^MT (RustCrypto/signatures#1453) and raw OIDs 0x01-0x15
    # (RustCrypto/signatures#1442) are not exposed.
    for name in ("XMSSMT_SHAKE256_40_2_256", "XMSSMT_SHA2_20_2_256"):
        assert not hasattr(XMSS, name)


def test_invalid_parameters(key):
    with pytest.raises(ValueError):
        XMSS.XMSS_SHA2_10_256.load_private_key(key.to_bytes())
    with pytest.raises(ValueError):
        XMSS.XMSS_SHA2_10_256.load_public_key(key.public_key().to_bytes())
    with pytest.raises(ValueError):
        key.algorithm.load_private_key(key.to_bytes()[:-1])
    assert key.public_key().verify(b"", b"m") is False


def test_types(key):
    with pytest.raises(TypeError):
        key.sign("message")
    with pytest.raises(TypeError):
        key.sign(message=b"m")
    with pytest.raises(TypeError):
        key.public_key().verify(b"s", "m")


def test_private_key_handling(key):
    assert repr(key) == "<XMSSPrivateKey XMSS.XMSSMT_SHAKE256_60_12_256>"
    assert repr(key.public_key()) == "<XMSSPublicKey XMSS.XMSSMT_SHAKE256_60_12_256>"
    same = key
    assert key == same
    assert key != XMSS.XMSSMT_SHAKE256_60_12_256.generate()
    for operation in (pickle.dumps, copy.copy, copy.deepcopy, hash):
        with pytest.raises(TypeError):
            operation(key)
