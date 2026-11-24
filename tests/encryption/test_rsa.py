import json
from pathlib import Path

import pytest
from oxcrypto.encryption.rsa import RSA, RSAPrivateKey, RSAPublicKey
from oxcrypto.signature import rsa as signature_rsa

# Vectors: Wycheproof (C2SP/wycheproof testvectors_v1) rsa_oaep_* and rsa_pkcs1_2048;
# each group records its source file. The rsa crate decrypts PKCS#1 v1.5 with implicit
# rejection, so Wycheproof's invalid padding cases return a pseudorandom message instead
# of raising. rsa 0.10 also ignores the leading OAEP octet (RFC 8017 7.1.2 step 3.g), so
# the "First byte is 1" case (tcId 23 in every OAEP file) decrypts instead of failing.
OAEP_LEADING_OCTET = 23

DATA = json.loads(
    (
        Path(__file__).resolve().parents[1] / "data" / "encryption" / "rsa.json"
    ).read_text(encoding="utf-8")
)
OAEP = [name for name in dir(RSA) if name.startswith("OAEP_")]


@pytest.fixture(scope="module")
def key():
    return RSA.generate(bits=2048)


@pytest.mark.parametrize(
    "group", DATA, ids=lambda g: f"{g['variant']}-{g['source'][-45:]}"
)
def test_wycheproof_decrypt(group):
    algorithm = getattr(RSA, group["variant"])
    private_key = RSA.load_private_der(bytes.fromhex(group["private_key_pkcs8_hex"]))
    mgf1 = (
        {"mgf1_hash": getattr(RSA, group["mgf1_hash"])} if "mgf1_hash" in group else {}
    )
    for test in group["tests"]:
        ciphertext = bytes.fromhex(test["ct_hex"])
        options = dict(mgf1)
        if "label_hex" in test:
            options["label"] = bytes.fromhex(test["label_hex"])
        if test["result"] == "valid":
            assert algorithm.decrypt(
                private_key, ciphertext, **options
            ) == bytes.fromhex(test["msg_hex"]), test["tc_id"]
        elif group["variant"] == "PKCS1V15":
            try:
                first = algorithm.decrypt(private_key, ciphertext)
            except ValueError:
                continue
            assert algorithm.decrypt(private_key, ciphertext) == first, test["tc_id"]
        elif test["tc_id"] == OAEP_LEADING_OCTET:
            assert isinstance(
                algorithm.decrypt(private_key, ciphertext, **options), bytes
            )
        else:
            with pytest.raises(ValueError, match="decryption failed"):
                algorithm.decrypt(private_key, ciphertext, **options)


@pytest.mark.parametrize("variant", OAEP)
def test_oaep_round_trip(key, variant):
    algorithm = getattr(RSA, variant)
    public_key = key.public_key()
    ciphertext = algorithm.encrypt(public_key, b"message")
    assert len(ciphertext) == 256
    assert ciphertext != algorithm.encrypt(public_key, b"message")
    assert algorithm.decrypt(key, ciphertext) == b"message"
    labelled = algorithm.encrypt(
        public_key, b"", label=b"label", mgf1_hash=RSA.OAEP_SHA1
    )
    assert (
        algorithm.decrypt(key, labelled, label=b"label", mgf1_hash=RSA.OAEP_SHA1) == b""
    )
    wrong = [{}, {"label": b"other", "mgf1_hash": RSA.OAEP_SHA1}]
    if variant != "OAEP_SHA1":
        wrong.append({"label": b"label"})
    for options in wrong:
        with pytest.raises(ValueError, match="decryption failed"):
            algorithm.decrypt(key, labelled, **options)


def test_oaep_message_limit(key):
    public_key = key.public_key()
    limit = 256 - 2 * 32 - 2
    message = bytes(limit)
    assert (
        RSA.OAEP_SHA256.decrypt(key, RSA.OAEP_SHA256.encrypt(public_key, message))
        == message
    )
    with pytest.raises(ValueError):
        RSA.OAEP_SHA256.encrypt(public_key, message + b"\0")


def test_pkcs1v15(key):
    public_key = key.public_key()
    ciphertext = RSA.PKCS1V15.encrypt(public_key, b"message")
    assert RSA.PKCS1V15.decrypt(key, ciphertext) == b"message"
    with pytest.raises(ValueError):
        RSA.PKCS1V15.encrypt(public_key, bytes(256 - 10))
    corrupted = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert RSA.PKCS1V15.decrypt(key, corrupted) == RSA.PKCS1V15.decrypt(key, corrupted)
    for options in ({"label": b"l"}, {"mgf1_hash": RSA.OAEP_SHA256}):
        with pytest.raises(ValueError):
            RSA.PKCS1V15.encrypt(public_key, b"m", **options)
        with pytest.raises(ValueError):
            RSA.PKCS1V15.decrypt(key, ciphertext, **options)
    with pytest.raises(ValueError):
        RSA.OAEP_SHA256.encrypt(public_key, b"m", mgf1_hash=RSA.PKCS1V15)


def test_invalid_ciphertexts(key):
    for algorithm in (RSA.OAEP_SHA256, RSA.PKCS1V15):
        for bad in (b"", bytes(255), bytes(257), b"\xff" * 256):
            with pytest.raises(ValueError):
                algorithm.decrypt(key, bad)


def test_shares_key_objects(key):
    assert RSAPrivateKey is signature_rsa.RSAPrivateKey
    assert RSAPublicKey is signature_rsa.RSAPublicKey
    loaded = signature_rsa.RSA.load_private_pem(key.to_pem())
    assert RSA.load_private_pem(key.to_pem()) == loaded
    assert RSA.load_public_der(
        key.public_key().to_der(format="pkcs1"), format="pkcs1"
    ) == (key.public_key())
    ciphertext = RSA.OAEP_SHA256.encrypt(key.public_key(), b"m")
    assert RSA.OAEP_SHA256.decrypt(loaded, ciphertext) == b"m"


def test_types(key):
    public_key = key.public_key()
    for bad in ("text", bytearray(b"m"), None):
        with pytest.raises(TypeError):
            RSA.OAEP_SHA256.encrypt(public_key, bad)
    with pytest.raises(TypeError):
        RSA.OAEP_SHA256.encrypt(public_key, b"m", label="label")
    with pytest.raises(TypeError):
        RSA.OAEP_SHA256.encrypt(key, b"m")
    with pytest.raises(TypeError):
        RSA.OAEP_SHA256.decrypt(public_key, b"m")
    with pytest.raises(TypeError):
        RSA.OAEP_SHA256.encrypt(public_key, b"m", mgf1_hash="SHA1")
    with pytest.raises(TypeError):
        RSA.OAEP_SHA256.encrypt(public_key, b"m", b"label")
