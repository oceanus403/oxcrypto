import pickle

import oxcrypto
import pytest
from oxcrypto.mac import MacKey, MacState
from oxcrypto.mac.cbc_mac import CBC_MAC
from oxcrypto.mac.cmac import CMAC
from oxcrypto.mac.hmac import HMAC
from oxcrypto.mac.pmac import PMAC
from oxcrypto.mac.retail_mac import RETAIL_MAC
from oxcrypto.universal_hash.ghash import GHASH
from oxcrypto.universal_hash.poly1305 import POLY1305
from oxcrypto.universal_hash.polyval import POLYVAL

SELECTORS = (CBC_MAC, CMAC, HMAC, PMAC, RETAIL_MAC, GHASH, POLY1305, POLYVAL)
VARIANTS = [
    pytest.param(getattr(selector, name), id=f"{selector.__name__}.{name}")
    for selector in SELECTORS
    for name in dir(selector)
    if name.isupper()
]


@pytest.mark.parametrize("algorithm", VARIANTS)
def test_every_variant_round_trips(algorithm):
    key = algorithm.generate()
    assert isinstance(key, MacKey)
    message = bytes(range(100))
    tag = key.mac(message)
    assert algorithm.generate().verify(tag, message) is False
    key.verify_or_raise(tag, message)

    state = key.new()
    state.update(message[:33])
    state.update(message[33:])
    assert state.finalize() == tag


def test_selectors_are_frozen_enums():
    assert CMAC.AES128 == CMAC.AES128
    assert CMAC.AES128 != CMAC.AES256
    assert HMAC.SHA256.__class__.__module__ == "oxcrypto.mac.hmac"
    with pytest.raises(AttributeError):
        CMAC.AES128.extra = 1


def test_hmac_accepts_any_key_length():
    for key in (b"", b"k", bytes(1000)):
        mac_key = HMAC.SHA256.from_bytes(key)
        mac_key.verify_or_raise(mac_key.mac(b"data"), b"data")


def test_hmac_selector_excludes_incompatible_hashes():
    for name in (
        "ASCON_HASH256",
        "BLAKE2B512",
        "BLAKE3",
        "KECCAK256",
        "SHA3_256",
        "SKEIN512_512",
        "SHA1_CHECKED",
    ):
        assert not hasattr(HMAC, name)


def test_invalid_key_length_raises_value_error():
    for algorithm, key in (
        (CMAC.AES128, bytes(15)),
        (POLY1305.POLY1305, bytes(16)),
        (GHASH.GHASH, bytes(32)),
    ):
        with pytest.raises(ValueError, match="invalid key length"):
            algorithm.from_bytes(key)


def test_wrong_tag_length_raises_invalid_tag():
    key = CMAC.AES128.from_bytes(bytes(16))
    tag = key.mac(b"data")
    for bad in (b"", tag[:-1], tag + b"\0"):
        with pytest.raises(oxcrypto.InvalidTag):
            key.verify_or_raise(bad, b"data")


def test_inputs_require_bytes():
    with pytest.raises(TypeError):
        HMAC.SHA256.from_bytes("key")
    with pytest.raises(TypeError):
        HMAC.SHA256.from_bytes(b"key").mac("data")
    with pytest.raises(TypeError):
        HMAC.SHA256.from_bytes(b"key").new().update("data")
    with pytest.raises(TypeError):
        HMAC.SHA256.from_bytes(key=b"key")


def test_state_contract():
    key = HMAC.SHA256.from_bytes(bytes(32))
    state = key.new()
    assert isinstance(state, MacState)
    state.update(b"ab")
    fork = state.copy()
    state.update(b"c")
    fork.update(b"x")
    assert state.finalize() == key.mac(b"abc")
    assert fork.finalize() == key.mac(b"abx")

    for finished in (
        lambda: state.update(b""),
        state.finalize,
        state.copy,
        lambda: state.verify_or_raise(b""),
    ):
        with pytest.raises(ValueError, match="finalized"):
            finished()

    state.reset()
    state.update(b"abc")
    state.verify_or_raise(key.mac(b"abc"))

    state.reset()
    state.update(b"abc")
    assert state.verify(key.mac(b"abc")) is True

    state.reset()
    assert state.verify(bytes(32)) is False
    with pytest.raises(ValueError, match="finalized"):
        state.finalize()

    state.reset()
    with pytest.raises(oxcrypto.InvalidTag):
        state.verify_or_raise(bytes(32))
    with pytest.raises(ValueError, match="finalized"):
        state.finalize()


def test_state_hides_key_and_refuses_pickling():
    key = bytes.fromhex("8badf00d" * 8)
    state = HMAC.SHA256.from_bytes(key).new()
    assert key.hex() not in repr(state)
    with pytest.raises(TypeError):
        pickle.dumps(state)
