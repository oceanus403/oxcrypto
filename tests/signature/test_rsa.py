import copy
import hashlib
import json
import pickle
from pathlib import Path

import pytest
from oxcrypto.signature.rsa import RSA, RSAPrivateKey, RSAPublicKey

# Vectors: Wycheproof (C2SP/wycheproof testvectors_v1) rsa_signature_*, rsa_pss_* and
# rsa_pkcs1_2048_sig_gen; each group records its source file. PSS groups whose MGF1
# hash differs from the message hash are omitted (unsupported upstream). The rsa crate's
# key decoder rejects keys with a prime wider than half the modulus, so the sig_gen keys
# with unbalanced primes must fail to load.

DATA = json.loads(
    (Path(__file__).resolve().parents[1] / "data" / "signature" / "rsa.json").read_text(
        encoding="utf-8"
    )
)
HASHES = {
    "SHA1": hashlib.sha1,
    "SHA224": hashlib.sha224,
    "SHA256": hashlib.sha256,
    "SHA384": hashlib.sha384,
    "SHA512": hashlib.sha512,
    "SHA512_224": lambda data: hashlib.new("sha512_224", data),
    "SHA512_256": lambda data: hashlib.new("sha512_256", data),
    "SHA3_224": hashlib.sha3_224,
    "SHA3_256": hashlib.sha3_256,
    "SHA3_384": hashlib.sha3_384,
    "SHA3_512": hashlib.sha3_512,
}
VARIANTS = [f"{padding}_{hash}" for padding in ("PKCS1V15", "PSS") for hash in HASHES]


def digest(variant, message):
    return HASHES[variant.split("_", 1)[1]](message).digest()


@pytest.fixture(scope="module")
def key():
    return RSA.generate(bits=2048)


@pytest.mark.parametrize(
    "group", DATA["verify"], ids=lambda g: f"{g['variant']}-{g['source'][-40:]}"
)
def test_wycheproof_verify(group):
    algorithm = getattr(RSA, group["variant"])
    public_key = RSA.load_public_der(bytes.fromhex(group["public_key_der_hex"]))
    options = {"salt_length": group["salt_length"]} if "salt_length" in group else {}
    for test in group["tests"]:
        message = bytes.fromhex(test["msg_hex"])
        signature = bytes.fromhex(test["sig_hex"])
        expected = test["result"] == "valid"
        assert (
            algorithm.verify(public_key, signature, message, **options) is expected
        ), test["tc_id"]
        prehash = digest(group["variant"], message)
        assert (
            algorithm.verify_prehash(public_key, signature, prehash, **options)
            is expected
        ), test["tc_id"]


@pytest.mark.parametrize("group", DATA["sign"], ids=lambda g: g["variant"])
def test_wycheproof_sign(group):
    algorithm = getattr(RSA, group["variant"])
    der = bytes.fromhex(group["private_key_pkcs8_hex"])
    if group["unbalanced_primes"]:
        with pytest.raises(ValueError):
            RSA.load_private_der(der)
        return
    private_key = RSA.load_private_der(der)
    for test in group["tests"]:
        message = bytes.fromhex(test["msg_hex"])
        signature = bytes.fromhex(test["sig_hex"])
        assert algorithm.sign(private_key, message) == signature, test["tc_id"]
        prehash = digest(group["variant"], message)
        assert algorithm.sign_prehash(private_key, prehash) == signature


@pytest.mark.parametrize("variant", VARIANTS)
def test_round_trip(key, variant):
    algorithm = getattr(RSA, variant)
    public_key = key.public_key()
    signature = algorithm.sign(key, b"message")
    assert len(signature) == 256
    assert algorithm.verify(public_key, signature, b"message")
    assert not algorithm.verify(public_key, signature, b"other")
    assert not algorithm.verify(public_key, signature[:-1], b"message")
    prehash = digest(variant, b"message")
    assert algorithm.verify_prehash(
        public_key, algorithm.sign_prehash(key, prehash), prehash
    )
    with pytest.raises(ValueError):
        algorithm.sign_prehash(key, prehash + b"\0")
    with pytest.raises(ValueError):
        algorithm.verify_prehash(public_key, signature, prehash[:-1])


def test_pss_salt_length(key):
    public_key = key.public_key()
    algorithm = RSA.PSS_SHA256
    first = algorithm.sign(key, b"message")
    assert first != algorithm.sign(key, b"message")
    for salt_length in (0, 20, 64):
        signature = algorithm.sign(key, b"message", salt_length=salt_length)
        assert algorithm.verify(
            public_key, signature, b"message", salt_length=salt_length
        )
        assert not algorithm.verify(public_key, signature, b"message", salt_length=33)
    assert algorithm.sign(key, b"m", salt_length=0) == algorithm.sign(
        key, b"m", salt_length=0
    )
    for bad in (-1, 2**40, 2**64, 1000):
        with pytest.raises(ValueError):
            algorithm.sign(key, b"message", salt_length=bad)
        with pytest.raises(ValueError):
            algorithm.sign_prehash(key, digest("PSS_SHA256", b"m"), salt_length=bad)
    assert not algorithm.verify(public_key, first, b"message", salt_length=1000)
    with pytest.raises(ValueError):
        algorithm.verify(public_key, first, b"message", salt_length=-1)
    with pytest.raises(ValueError):
        RSA.PKCS1V15_SHA256.sign(key, b"message", salt_length=32)
    with pytest.raises(TypeError):
        algorithm.sign(key, b"message", salt_length="32")


def test_pkcs1v15_is_deterministic(key):
    algorithm = RSA.PKCS1V15_SHA256
    assert algorithm.sign(key, b"message") == algorithm.sign(key, b"message")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"bits": 2047},
        {"bits": 1024},
        {"bits": 8193},
        {"bits": -1},
        {"public_exponent": 3},
        {"public_exponent": 65536},
        {"public_exponent": 65538},
        {"public_exponent": 2**33 + 1},
        {"public_exponent": -65537},
    ],
)
def test_generate_rejects_parameters(kwargs):
    with pytest.raises(ValueError):
        RSA.generate(**kwargs)


def test_generate_parameters():
    key = RSA.generate(bits=2056, public_exponent=2**17 + 1)
    assert key.key_size == 2056
    assert key.public_key().key_size == 2056
    with pytest.raises(TypeError):
        RSA.generate(bits="2048")
    with pytest.raises(TypeError):
        RSA.generate(2048)


@pytest.mark.parametrize("format", ["pkcs8", "pkcs1"])
def test_private_serialization(key, format):
    der = key.to_der(format=format)
    pem = key.to_pem(format=format)
    label = b"PRIVATE KEY" if format == "pkcs8" else b"RSA PRIVATE KEY"
    assert pem.startswith(b"-----BEGIN " + label + b"-----\n")
    assert RSA.load_private_der(der, format=format) == key
    assert RSA.load_private_pem(pem, format=format) == key
    other = "pkcs1" if format == "pkcs8" else "pkcs8"
    with pytest.raises(ValueError):
        RSA.load_private_der(der, format=other)
    with pytest.raises(ValueError):
        RSA.load_private_pem(pem, format=other)


@pytest.mark.parametrize("format", ["spki", "pkcs1"])
def test_public_serialization(key, format):
    public_key = key.public_key()
    der = public_key.to_der(format=format)
    pem = public_key.to_pem(format=format)
    label = b"PUBLIC KEY" if format == "spki" else b"RSA PUBLIC KEY"
    assert pem.startswith(b"-----BEGIN " + label + b"-----\n")
    assert RSA.load_public_der(der, format=format) == public_key
    assert RSA.load_public_pem(pem, format=format) == public_key
    assert hash(RSA.load_public_der(der, format=format)) == hash(public_key)


def test_encrypted_pkcs8(key):
    der = key.to_der(password=b"correct horse")
    pem = key.to_pem(password=b"correct horse")
    assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
    assert der != key.to_der(password=b"correct horse")
    assert RSA.load_private_der(der, password=b"correct horse") == key
    assert RSA.load_private_pem(pem, password=b"correct horse") == key
    for bad in (b"wrong", None):
        with pytest.raises(ValueError):
            RSA.load_private_der(der, password=bad)
        with pytest.raises(ValueError):
            RSA.load_private_pem(pem, password=bad)
    with pytest.raises(ValueError):
        key.to_der(password=b"")
    with pytest.raises(ValueError):
        key.to_der(format="pkcs1", password=b"pw")
    with pytest.raises(ValueError):
        RSA.load_private_der(key.to_der(format="pkcs1"), format="pkcs1", password=b"pw")


def test_invalid_encodings(key):
    for bad in (b"", b"\x30\x00", key.public_key().to_der()):
        with pytest.raises(ValueError):
            RSA.load_private_der(bad)
    with pytest.raises(ValueError):
        RSA.load_public_der(key.to_der())
    with pytest.raises(ValueError):
        RSA.load_public_pem(b"\xff")
    with pytest.raises(ValueError):
        key.to_der(format="sec1")
    with pytest.raises(ValueError):
        key.public_key().to_pem(format="pkcs8")
    with pytest.raises(ValueError):
        RSA.load_public_der(key.public_key().to_der(), format="pkcs8")
    with pytest.raises(TypeError):
        RSA.load_private_der(bytearray(key.to_der()))
    with pytest.raises(TypeError):
        RSA.load_private_der(key.to_der(), "pkcs8")


def test_loads_small_keys_for_compatibility():
    group = next(
        g
        for g in DATA["verify"]
        if g["source"].endswith("rsa_signature_2048_sha256_test.json")
    )
    public_key = RSA.load_public_der(bytes.fromhex(group["public_key_der_hex"]))
    assert public_key.key_size == 2048


RSA_512_PKCS1 = b"""-----BEGIN RSA PRIVATE KEY-----
MIIBOwIBAAJBAMPVUw3nh33PxCizvlKLL9PjcEiAerkHkaAILJ9pqX9JKF3YBJf6
H7M+yYUeotOHPIHnAQ1se6RtjHmvmBEA/TMCAwEAAQJAX+g5pLWfRZ5bExP0Qbio
07yvYNKLR9LNHvLh57B3sj3k6v7/bcKWT81KaTBzBAX8dkHxv7ZHGweZg+tYYaCW
AQIhAP1PTts+3GVHpvaG/HxvJ1no1sKsDRsLYdDZch7f43V7AiEAxenANX9im+aW
VsUAfUOBUSTxzpMUSLkWi0t2rOaknakCIQCwDKqVnf63NTFJLU/Ve7sxta1s5v7E
yQhWionSA3CmeQIgaZ6wrBw6ZNbvPolOFIuVFNfxj/vgJFtak6YHRIimK1kCIQCz
nw19H718o7E1UF5akQZUIBvqSjRABQu3/gfRdBP0Bw==
-----END RSA PRIVATE KEY-----
"""


def test_rejects_private_keys_outside_load_range():
    with pytest.raises(ValueError):
        RSA.load_private_pem(RSA_512_PKCS1, format="pkcs1")


def test_key_objects(key):
    public_key = key.public_key()
    assert isinstance(key, RSAPrivateKey)
    assert isinstance(public_key, RSAPublicKey)
    assert key == RSA.load_private_der(key.to_der())
    reloaded = RSA.load_public_der(public_key.to_der())
    assert reloaded == public_key
    assert hash(reloaded) == hash(public_key)
    assert key != RSA.generate(bits=2048)
    assert key != public_key
    assert public_key != RSA.generate(bits=2048).public_key()
    with pytest.raises(TypeError):
        hash(key)
    secret = key.to_der(format="pkcs1").hex()
    assert secret[200:264] not in repr(key)
    for value in (key, public_key):
        with pytest.raises(TypeError):
            copy.copy(value)
        with pytest.raises(TypeError):
            pickle.dumps(value)
    with pytest.raises(TypeError):
        RSA.PSS_SHA256.sign(public_key, b"message")
    with pytest.raises(TypeError):
        RSA.PSS_SHA256.verify(key, b"", b"message")
    for bad in ("text", bytearray(b"m"), memoryview(b"m"), None):
        with pytest.raises(TypeError):
            RSA.PSS_SHA256.sign(key, bad)
        with pytest.raises(TypeError):
            RSA.PSS_SHA256.verify(public_key, bad, b"m")
    with pytest.raises(TypeError):
        RSA.PSS_SHA256.sign(private_key=key, message=b"m")


def test_selector():
    assert RSA.PSS_SHA256 == RSA.PSS_SHA256
    assert RSA.PSS_SHA256 != RSA.PKCS1V15_SHA256
    assert {name for name in dir(RSA) if name.isupper()} == set(VARIANTS)
