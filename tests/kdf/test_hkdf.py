import hashlib
import hmac
import json
from pathlib import Path

import pytest
from oxcrypto.kdf.hkdf import HKDF

DATA = Path(__file__).parents[1] / "data" / "kdf"
VARIANTS = [name for name in dir(HKDF) if name.isupper()]


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def reference(name, ikm, salt, info, length):
    """RFC 5869 over Python's hmac module."""
    prk = hmac.digest(salt, ikm, name)
    okm, block = b"", b""
    for counter in range(1, -(-length // len(prk)) + 1):
        block = hmac.digest(prk, block + info + bytes([counter]), name)
        okm += block
    return prk, okm[:length]


# https://www.rfc-editor.org/rfc/rfc5869#appendix-A
@pytest.mark.parametrize("vector", load("hkdf_rfc5869.json"))
def test_rfc5869(vector):
    algorithm = getattr(HKDF, vector["variant"])
    ikm, info, prk, okm = (
        bytes.fromhex(vector[key]) for key in ("ikm", "info", "prk", "okm")
    )
    salt = None if vector["salt"] is None else bytes.fromhex(vector["salt"])
    length = vector["length"]
    assert algorithm.extract(ikm, salt=salt) == prk
    assert algorithm.expand(prk, info=info, length=length) == okm
    assert algorithm.derive(ikm, salt=salt, info=info, length=length) == okm


# https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
@pytest.mark.parametrize(
    "vector",
    load("hkdf_wycheproof.json"),
    ids=lambda vector: f"{vector['variant']}-{vector['tc_id']}",
)
def test_wycheproof(vector):
    algorithm = getattr(HKDF, vector["variant"])
    ikm, salt, info = (bytes.fromhex(vector[key]) for key in ("ikm", "salt", "info"))
    if vector["result"] == "valid":
        actual = algorithm.derive(ikm, salt=salt, info=info, length=vector["length"])
        assert actual == bytes.fromhex(vector["okm"])
    else:
        with pytest.raises(ValueError):
            algorithm.derive(ikm, salt=salt, info=info, length=vector["length"])


# HMAC-Streebog vectors from R 50.1.113-2016 (RFC 7836 section 4.1.1).
@pytest.mark.parametrize("vector", load("hkdf_streebog.json"))
def test_hmac_streebog(vector):
    algorithm = getattr(HKDF, vector["variant"])
    prk = algorithm.extract(
        bytes.fromhex(vector["ikm"]), salt=bytes.fromhex(vector["salt"])
    )
    assert prk == bytes.fromhex(vector["prk"])


@pytest.mark.parametrize(
    ("variant", "name"),
    [
        (variant, variant.lower())
        for variant in VARIANTS
        if variant.lower() in hashlib.algorithms_available
    ],
)
@pytest.mark.parametrize("length", [0, 1, 100])
def test_matches_python_hmac(variant, name, length):
    algorithm = getattr(HKDF, variant)
    prk, okm = reference(name, b"ikm" * 50, b"salt" * 40, b"info", length)
    assert algorithm.extract(b"ikm" * 50, salt=b"salt" * 40) == prk
    assert (
        algorithm.derive(b"ikm" * 50, salt=b"salt" * 40, info=b"info", length=length)
        == okm
    )


@pytest.mark.parametrize("variant", VARIANTS)
def test_limits_and_composition(variant):
    algorithm = getattr(HKDF, variant)
    prk = algorithm.extract(b"ikm", salt=b"salt")
    maximum = 255 * len(prk)
    okm = algorithm.derive(b"ikm", salt=b"salt", info=b"info", length=maximum)
    assert len(okm) == maximum
    assert algorithm.expand(prk, info=b"info", length=maximum) == okm
    # RFC 5869: an omitted salt is HashLen zero bytes, not an empty key.
    assert algorithm.extract(b"ikm") == algorithm.extract(b"ikm", salt=bytes(len(prk)))
    assert algorithm.derive(b"ikm", length=16) == algorithm.expand(
        algorithm.extract(b"ikm"), length=16
    )
    assert algorithm.expand(prk + b"x", length=16) != algorithm.expand(prk, length=16)
    for length in (-1, maximum + 1, 2**64, 2**128):
        with pytest.raises(ValueError):
            algorithm.derive(b"ikm", length=length)
        with pytest.raises(ValueError):
            algorithm.expand(prk, length=length)
    with pytest.raises(ValueError, match="prk must be at least"):
        algorithm.expand(prk[:-1], length=16)


def test_keyword_only_and_types():
    with pytest.raises(TypeError):
        HKDF.SHA256.derive(b"ikm", b"salt", b"info", 16)
    with pytest.raises(TypeError):
        HKDF.SHA256.expand(bytes(32), b"info", 16)
    with pytest.raises(TypeError):
        HKDF.SHA256.extract(b"ikm", b"salt")
    with pytest.raises(TypeError):
        HKDF.SHA256.derive("ikm", length=16)
    with pytest.raises(TypeError):
        HKDF.SHA256.derive(b"ikm", salt="salt", length=16)
    with pytest.raises(TypeError):
        HKDF.SHA256.derive(b"ikm", length=16.0)
    with pytest.raises(TypeError):
        HKDF.SHA256.derive(b"ikm")
