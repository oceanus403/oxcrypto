"""FN-DSA tests.

FIPS 206 is unpublished and NIST has no FN-DSA ACVP vectors yet, so these are
round-trip, size and negative tests; the `fn-dsa` crate runs its own KATs.
"""

import copy
import pickle

import pytest
from oxcrypto.signature.fn_dsa import FN_DSA, FNDSAPrivateKey, FNDSAPublicKey

SIZES = {"FN_DSA_512": (1345, 897, 666), "FN_DSA_1024": (2369, 1793, 1280)}


@pytest.mark.parametrize("name", SIZES)
def test_sign_and_verify(name):
    algorithm = getattr(FN_DSA, name)
    key = algorithm.generate()
    public = key.public_key()
    assert isinstance(key, FNDSAPrivateKey)
    assert isinstance(public, FNDSAPublicKey)
    assert key.algorithm == algorithm
    assert public.algorithm == algorithm
    private_size, public_size, signature_size = SIZES[name]
    assert len(key.to_bytes()) == private_size
    assert len(public.to_bytes()) == public_size

    signature = key.sign(b"message", context=b"context")
    assert len(signature) == signature_size
    assert public.verify(signature, b"message", context=b"context") is True
    assert public.verify(signature, b"message") is False
    assert public.verify(signature, b"other", context=b"context") is False
    assert public.verify(signature[:-1], b"message", context=b"context") is False
    for candidate in (signature, b""):
        with pytest.raises(ValueError, match="context"):
            public.verify(candidate, b"message", context=bytes(256))
    assert algorithm.generate().public_key().verify(signature, b"message") is False
    assert key.sign(b"m") != key.sign(b"m")
    assert public.verify(key.sign(b"m", context=b"x" * 255), b"m", context=b"x" * 255)


@pytest.mark.parametrize("name", SIZES)
def test_serialization(name):
    algorithm = getattr(FN_DSA, name)
    key = algorithm.generate()
    public = key.public_key()
    loaded = algorithm.load_private_bytes(key.to_bytes())
    assert loaded == key
    assert loaded.public_key() == public
    assert algorithm.load_public_bytes(public.to_bytes()) == public
    assert public.verify(loaded.sign(b"m"), b"m")


def test_invalid_parameters():
    key = FN_DSA.FN_DSA_512.generate()
    with pytest.raises(ValueError):
        key.sign(b"m", context=b"x" * 256)
    with pytest.raises(ValueError):
        key.sign(b"m", deterministic=True)
    with pytest.raises(ValueError):
        FN_DSA.FN_DSA_1024.load_private_bytes(key.to_bytes())
    with pytest.raises(ValueError):
        FN_DSA.FN_DSA_1024.load_public_bytes(key.public_key().to_bytes())
    with pytest.raises(ValueError):
        FN_DSA.FN_DSA_512.load_private_bytes(key.to_bytes()[:-1])
    with pytest.raises(ValueError):
        FN_DSA.FN_DSA_512.load_public_bytes(b"\x00" * 897)
    for operation in (key.to_der, key.to_pem, key.public_key().to_der):
        with pytest.raises(ValueError):
            operation()
    with pytest.raises(ValueError):
        FN_DSA.FN_DSA_512.load_public_der(b"\x30\x00")


def test_types():
    key = FN_DSA.FN_DSA_512.generate()
    with pytest.raises(TypeError):
        key.sign("message")
    with pytest.raises(TypeError):
        key.sign(b"m", b"context")
    with pytest.raises(TypeError):
        key.public_key().verify(b"s", "m")


def test_private_key_handling():
    key = FN_DSA.FN_DSA_512.generate()
    assert repr(key) == "<FNDSAPrivateKey FN_DSA.FN_DSA_512>"
    assert repr(key.public_key()) == "<FNDSAPublicKey FN_DSA.FN_DSA_512>"
    assert key != FN_DSA.FN_DSA_512.generate()
    for operation in (pickle.dumps, copy.copy, copy.deepcopy, hash):
        with pytest.raises(TypeError):
            operation(key)
