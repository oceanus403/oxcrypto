"""ML-DSA tests.

Known-answer vectors: NIST ACVP-Server `ML-DSA-keyGen-FIPS204` and
`ML-DSA-sigVer-FIPS204` (external interface, pure), from
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files.
Signing is checked against libcrux-ml-dsa in the Rust differential tests.
"""

import base64
import copy
import json
import pickle
from pathlib import Path

import pytest
from oxcrypto.signature.ml_dsa import ML_DSA, MLDSAPrivateKey, MLDSAPublicKey

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "signature" / "ml_dsa.json").read_text(
        encoding="utf-8"
    )
)
VARIANTS = ["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"]


@pytest.mark.parametrize("vector", VECTORS["keygen"], ids=lambda v: v["variant"])
def test_keygen(vector):
    seed = bytes.fromhex(vector["seed"])
    key = getattr(ML_DSA, vector["variant"]).load_private_bytes(seed)
    assert key.to_bytes() == seed
    assert key.public_key().to_bytes() == bytes.fromhex(vector["public_key"])


@pytest.mark.parametrize("vector", VECTORS["verify"], ids=lambda v: v["variant"])
def test_verify(vector):
    algorithm = getattr(ML_DSA, vector["variant"])
    key = algorithm.load_public_bytes(bytes.fromhex(vector["public_key"]))
    actual = key.verify(
        bytes.fromhex(vector["signature"]),
        bytes.fromhex(vector["message"]),
        context=bytes.fromhex(vector["context"]),
    )
    assert actual is vector["valid"]


@pytest.mark.parametrize("name", VARIANTS)
def test_sign_and_verify(name):
    algorithm = getattr(ML_DSA, name)
    key = algorithm.generate()
    public = key.public_key()
    assert isinstance(key, MLDSAPrivateKey)
    assert isinstance(public, MLDSAPublicKey)
    assert key.algorithm == algorithm
    assert public.algorithm == algorithm

    signature = key.sign(b"message", context=b"context")
    assert public.verify(signature, b"message", context=b"context") is True
    assert public.verify(signature, b"message") is False
    assert public.verify(signature, b"other", context=b"context") is False
    assert public.verify(signature[:-1], b"message", context=b"context") is False
    for candidate in (signature, b""):
        with pytest.raises(ValueError, match="context"):
            public.verify(candidate, b"message", context=bytes(256))
    assert public.verify(b"", b"message") is False
    assert algorithm.generate().public_key().verify(signature, b"message") is False

    assert key.sign(b"m", deterministic=True) == key.sign(b"m", deterministic=True)
    assert key.sign(b"m") != key.sign(b"m")
    assert public.verify(key.sign(b"m", context=b"x" * 255), b"m", context=b"x" * 255)


@pytest.mark.parametrize("name", VARIANTS)
def test_serialization(name):
    algorithm = getattr(ML_DSA, name)
    key = algorithm.generate()
    public = key.public_key()
    assert algorithm.load_private_bytes(key.to_bytes()) == key
    assert algorithm.load_public_bytes(public.to_bytes()) == public
    assert algorithm.load_private_der(key.to_der()) == key
    assert algorithm.load_private_pem(key.to_pem(format="pkcs8")) == key
    assert key.to_pem().startswith(b"-----BEGIN PRIVATE KEY-----\n")
    encrypted = key.to_der(password=b"password")
    assert algorithm.load_private_der(encrypted, password=b"password") == key
    encrypted = key.to_pem(password=b"password")
    assert encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
    assert algorithm.load_private_pem(encrypted, password=b"password") == key
    with pytest.raises(ValueError):
        algorithm.load_private_pem(encrypted, password=b"wrong")
    with pytest.raises(ValueError):
        algorithm.load_private_pem(encrypted)
    assert algorithm.load_public_der(public.to_der()) == public
    assert algorithm.load_public_pem(public.to_pem(format="spki")) == public
    assert public.to_pem().startswith(b"-----BEGIN PUBLIC KEY-----\n")


def test_invalid_parameters():
    key = ML_DSA.ML_DSA_44.generate()
    with pytest.raises(ValueError):
        key.sign(b"m", context=b"x" * 256)
    with pytest.raises(ValueError):
        ML_DSA.ML_DSA_44.load_private_bytes(b"\x00" * 31)
    with pytest.raises(ValueError):
        ML_DSA.ML_DSA_44.load_public_bytes(b"\x00" * 10)
    with pytest.raises(ValueError):
        ML_DSA.ML_DSA_65.load_private_der(key.to_der())
    with pytest.raises(ValueError):
        ML_DSA.ML_DSA_65.load_public_der(key.public_key().to_der())
    with pytest.raises(ValueError):
        ML_DSA.ML_DSA_44.load_public_pem(key.to_pem())
    with pytest.raises(ValueError):
        ML_DSA.ML_DSA_44.load_private_der(b"garbage")
    with pytest.raises(ValueError):
        key.to_der(format="spki")
    with pytest.raises(ValueError):
        key.public_key().to_der(format="pkcs8")


def test_types():
    key = ML_DSA.ML_DSA_44.generate()
    with pytest.raises(TypeError):
        key.sign("message")
    with pytest.raises(TypeError):
        key.sign(message=b"m")
    with pytest.raises(TypeError):
        key.sign(b"m", b"context")
    with pytest.raises(TypeError):
        ML_DSA.ML_DSA_44.load_private_bytes(bytearray(32))
    with pytest.raises(TypeError):
        key.public_key().verify(b"s", "m")


def test_openssl_private_key_formats():
    vectors = json.loads(
        (
            Path(__file__).parents[1] / "data" / "encoding" / "openssl_pq_pkcs8.json"
        ).read_text(encoding="utf-8")
    )
    vector = next(v for v in vectors if v["algorithm"].startswith("ML_DSA"))
    algorithm = getattr(ML_DSA, vector["algorithm"])
    seed_only = vector["seed_only"].encode()
    key = algorithm.load_private_pem(seed_only)
    assert algorithm.load_private_pem(vector["seed_priv"].encode()) == key
    assert key.to_pem() == seed_only
    assert key.public_key().to_pem() == vector["public"].encode()
    both = bytearray(base64.b64decode(vector["seed_priv"].split("-----")[2]))
    both[-1] ^= 1
    with pytest.raises(ValueError, match="does not match its seed"):
        algorithm.load_private_der(bytes(both))
    with pytest.raises(ValueError, match="without a seed"):
        algorithm.load_private_pem(vector["priv_only"].encode())


def test_private_key_handling():
    key = ML_DSA.ML_DSA_65.generate()
    assert repr(key) == "<MLDSAPrivateKey ML_DSA.ML_DSA_65>"
    assert repr(key.public_key()) == "<MLDSAPublicKey ML_DSA.ML_DSA_65>"
    assert key != ML_DSA.ML_DSA_65.generate()
    assert key != ML_DSA.ML_DSA_44.load_private_bytes(key.to_bytes())
    for operation in (pickle.dumps, copy.copy, copy.deepcopy, hash):
        with pytest.raises(TypeError):
            operation(key)


def _der(tag: int, body: bytes) -> bytes:
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def _int(value: int) -> bytes:
    return _der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def _encrypted(oid: bytes, kdf_params: bytes) -> bytes:
    pbes2 = bytes.fromhex("2a864886f70d01050d")
    aes256_cbc = bytes.fromhex("60864801650304012a")
    kdf = _der(0x30, _der(0x06, oid) + _der(0x30, kdf_params))
    scheme = _der(0x30, _der(0x06, aes256_cbc) + _der(0x04, bytes(16)))
    algorithm = _der(0x30, _der(0x06, pbes2) + _der(0x30, kdf + scheme))
    return _der(0x30, algorithm + _der(0x04, bytes(64)))


def _scrypt(n: int, r: int, p: int) -> bytes:
    oid = bytes.fromhex("2b06010401da47040b")
    return _encrypted(oid, _der(0x04, bytes(16)) + _int(n) + _int(r) + _int(p))


@pytest.mark.parametrize(
    ("der", "match"),
    [
        (_scrypt(0, 8, 1), "unsupported scrypt"),
        (_scrypt(1, 8, 1), "unsupported scrypt"),
        (_scrypt(3, 8, 1), "unsupported scrypt"),
        (_scrypt(2**21, 8, 1), "unsupported scrypt"),
        (_scrypt(2**63, 2**15, 1), "unsupported scrypt"),
        (_scrypt(2**14, 2**15, 2**15), "unsupported scrypt"),
        (_scrypt(2**14, 1024, 1), "unsupported scrypt"),
        (
            _encrypted(
                bytes.fromhex("2a864886f70d01050c"),
                _der(0x04, bytes(16))
                + _int(10_000_001)
                + _der(
                    0x30, _der(0x06, bytes.fromhex("2a864886f70d0209")) + b"\x05\x00"
                ),
            ),
            "unsupported PBKDF2",
        ),
    ],
)
def test_encrypted_key_kdf_limits(der, match):
    with pytest.raises(ValueError, match=match):
        ML_DSA.ML_DSA_44.load_private_der(der, password=b"password")
