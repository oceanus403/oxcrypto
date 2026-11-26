"""SLH-DSA tests.

Known-answer vectors: NIST ACVP-Server `SLH-DSA-keyGen-FIPS205`,
`SLH-DSA-sigGen-FIPS205` (deterministic, external interface, pure) and
`SLH-DSA-sigVer-FIPS205`, from
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files.
"""

import copy
import json
import pickle
from pathlib import Path

import pytest
from oxcrypto.signature.slh_dsa import SLH_DSA, SLHDSAPrivateKey, SLHDSAPublicKey

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "signature" / "slh_dsa.json").read_text(
        encoding="utf-8"
    )
)
VARIANTS = [
    f"SLH_DSA_{h}_{n}{v}"
    for h in ("SHA2", "SHAKE")
    for n in (128, 192, 256)
    for v in "SF"
]
FAST = [name for name in VARIANTS if name.endswith("F")]


@pytest.mark.parametrize("vector", VECTORS["keygen"], ids=lambda v: v["variant"])
def test_keygen(vector):
    private = bytes.fromhex(vector["private_key"])
    key = getattr(SLH_DSA, vector["variant"]).load_private_bytes(private)
    assert key.to_bytes() == private
    assert key.public_key().to_bytes() == bytes.fromhex(vector["public_key"])


@pytest.mark.parametrize("vector", VECTORS["sign"], ids=lambda v: v["variant"])
def test_sign(vector):
    algorithm = getattr(SLH_DSA, vector["variant"])
    key = algorithm.load_private_bytes(bytes.fromhex(vector["private_key"]))
    message = bytes.fromhex(vector["message"])
    context = bytes.fromhex(vector["context"])
    signature = key.sign(message, context=context, deterministic=True)
    assert signature == bytes.fromhex(vector["signature"])
    assert key.public_key().verify(signature, message, context=context) is True


@pytest.mark.parametrize("vector", VECTORS["verify"], ids=lambda v: v["variant"])
def test_verify(vector):
    algorithm = getattr(SLH_DSA, vector["variant"])
    key = algorithm.load_public_bytes(bytes.fromhex(vector["public_key"]))
    actual = key.verify(
        bytes.fromhex(vector["signature"]),
        bytes.fromhex(vector["message"]),
        context=bytes.fromhex(vector["context"]),
    )
    assert actual is vector["valid"]


@pytest.mark.parametrize("name", VARIANTS)
def test_generate(name):
    algorithm = getattr(SLH_DSA, name)
    key = algorithm.generate()
    public = key.public_key()
    assert isinstance(key, SLHDSAPrivateKey)
    assert isinstance(public, SLHDSAPublicKey)
    assert key.algorithm == algorithm
    assert public.algorithm == algorithm
    assert algorithm.load_private_bytes(key.to_bytes()) == key
    assert algorithm.load_public_bytes(public.to_bytes()) == public
    assert algorithm.load_private_der(key.to_der()) == key
    assert algorithm.load_public_pem(public.to_pem()) == public


@pytest.mark.parametrize("name", FAST)
def test_sign_and_verify(name):
    key = getattr(SLH_DSA, name).generate()
    public = key.public_key()
    signature = key.sign(b"message", context=b"context")
    assert public.verify(signature, b"message", context=b"context") is True
    assert public.verify(signature, b"message") is False
    assert public.verify(signature, b"other", context=b"context") is False
    assert public.verify(signature[:-1], b"message", context=b"context") is False
    for candidate in (signature, b""):
        with pytest.raises(ValueError, match="context"):
            public.verify(candidate, b"message", context=bytes(256))
    assert key.sign(b"m", deterministic=True) == key.sign(b"m", deterministic=True)
    assert key.sign(b"m") != key.sign(b"m")


def test_serialization():
    algorithm = SLH_DSA.SLH_DSA_SHA2_128F
    key = algorithm.generate()
    public = key.public_key()
    assert algorithm.load_private_pem(key.to_pem()) == key
    assert key.to_pem().startswith(b"-----BEGIN PRIVATE KEY-----\n")
    encrypted = key.to_pem(password=b"password")
    assert algorithm.load_private_pem(encrypted, password=b"password") == key
    with pytest.raises(ValueError):
        algorithm.load_private_pem(encrypted, password=b"wrong")
    assert algorithm.load_public_der(public.to_der()) == public
    assert public.to_pem().startswith(b"-----BEGIN PUBLIC KEY-----\n")


def test_invalid_parameters():
    key = SLH_DSA.SLH_DSA_SHAKE_128F.generate()
    with pytest.raises(ValueError):
        key.sign(b"m", context=b"x" * 256)
    with pytest.raises(ValueError):
        SLH_DSA.SLH_DSA_SHAKE_128F.load_private_bytes(b"\x00" * 63)
    with pytest.raises(ValueError):
        SLH_DSA.SLH_DSA_SHAKE_128F.load_public_bytes(b"\x00" * 31)
    with pytest.raises(ValueError):
        SLH_DSA.SLH_DSA_SHA2_128F.load_private_der(key.to_der())
    with pytest.raises(ValueError):
        SLH_DSA.SLH_DSA_SHA2_128F.load_public_der(key.public_key().to_der())
    with pytest.raises(ValueError):
        key.to_der(format="spki")


def test_types():
    key = SLH_DSA.SLH_DSA_SHAKE_128F.generate()
    with pytest.raises(TypeError):
        key.sign("message")
    with pytest.raises(TypeError):
        key.sign(b"m", b"context")
    with pytest.raises(TypeError):
        key.public_key().verify(b"s", "m")


def test_private_key_handling():
    key = SLH_DSA.SLH_DSA_SHAKE_128F.generate()
    assert repr(key) == "<SLHDSAPrivateKey SLH_DSA.SLH_DSA_SHAKE_128F>"
    assert repr(key.public_key()) == "<SLHDSAPublicKey SLH_DSA.SLH_DSA_SHAKE_128F>"
    assert key != SLH_DSA.SLH_DSA_SHAKE_128F.generate()
    for operation in (pickle.dumps, copy.copy, copy.deepcopy, hash):
        with pytest.raises(TypeError):
            operation(key)


def test_private_key_of_other_parameter_set_is_rejected():
    key = SLH_DSA.SLH_DSA_SHA2_128F.generate()
    with pytest.raises(ValueError):
        SLH_DSA.SLH_DSA_SHAKE_128F.load_private_bytes(key.to_bytes())
