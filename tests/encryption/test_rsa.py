import json
from pathlib import Path

import pytest
from oxcrypto import InvalidTag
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
            assert private_key.decrypt(
                ciphertext, scheme=algorithm, **options
            ) == bytes.fromhex(test["msg_hex"]), test["tc_id"]
        elif group["variant"] == "PKCS1V15":
            try:
                first = private_key.decrypt(ciphertext, scheme=algorithm)
            except ValueError:
                continue
            assert private_key.decrypt(ciphertext, scheme=algorithm) == first, test[
                "tc_id"
            ]
        elif test["tc_id"] == OAEP_LEADING_OCTET:
            assert isinstance(
                private_key.decrypt(ciphertext, scheme=algorithm, **options), bytes
            )
        else:
            with pytest.raises(InvalidTag, match="decryption failed"):
                private_key.decrypt(ciphertext, scheme=algorithm, **options)


@pytest.mark.parametrize("variant", OAEP)
def test_oaep_round_trip(key, variant):
    algorithm = getattr(RSA, variant)
    public_key = key.public_key()
    ciphertext = public_key.encrypt(b"message", scheme=algorithm)
    assert len(ciphertext) == 256
    assert ciphertext != public_key.encrypt(b"message", scheme=algorithm)
    assert key.decrypt(ciphertext, scheme=algorithm) == b"message"
    labelled = public_key.encrypt(
        b"", scheme=algorithm, label=b"label", mgf1_hash=RSA.OAEP_SHA1
    )
    assert (
        key.decrypt(labelled, scheme=algorithm, label=b"label", mgf1_hash=RSA.OAEP_SHA1)
        == b""
    )
    wrong = [{}, {"label": b"other", "mgf1_hash": RSA.OAEP_SHA1}]
    if variant != "OAEP_SHA1":
        wrong.append({"label": b"label"})
    for options in wrong:
        with pytest.raises(InvalidTag, match="decryption failed"):
            key.decrypt(labelled, scheme=algorithm, **options)


def test_oaep_message_limit(key):
    public_key = key.public_key()
    limit = 256 - 2 * 32 - 2
    message = bytes(limit)
    assert (
        key.decrypt(
            public_key.encrypt(message, scheme=RSA.OAEP_SHA256), scheme=RSA.OAEP_SHA256
        )
        == message
    )
    with pytest.raises(ValueError):
        public_key.encrypt(message + b"\x00", scheme=RSA.OAEP_SHA256)


def test_pkcs1v15(key):
    public_key = key.public_key()
    ciphertext = public_key.encrypt(b"message", scheme=RSA.PKCS1V15)
    assert key.decrypt(ciphertext, scheme=RSA.PKCS1V15) == b"message"
    with pytest.raises(ValueError):
        public_key.encrypt(bytes(256 - 10), scheme=RSA.PKCS1V15)
    corrupted = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert key.decrypt(corrupted, scheme=RSA.PKCS1V15) == key.decrypt(
        corrupted, scheme=RSA.PKCS1V15
    )
    for options in ({"label": b"l"}, {"mgf1_hash": RSA.OAEP_SHA256}):
        with pytest.raises(ValueError):
            public_key.encrypt(b"m", scheme=RSA.PKCS1V15, **options)
        with pytest.raises(ValueError):
            key.decrypt(ciphertext, scheme=RSA.PKCS1V15, **options)
    with pytest.raises(ValueError):
        public_key.encrypt(b"m", scheme=RSA.OAEP_SHA256, mgf1_hash=RSA.PKCS1V15)


def test_invalid_ciphertexts(key):
    for algorithm in (RSA.OAEP_SHA256, RSA.PKCS1V15):
        for bad in (b"", bytes(255), bytes(257), b"\xff" * 256):
            with pytest.raises(InvalidTag):
                key.decrypt(bad, scheme=algorithm)


def test_shares_key_objects(key):
    assert RSAPrivateKey is signature_rsa.RSAPrivateKey
    assert RSAPublicKey is signature_rsa.RSAPublicKey
    loaded = signature_rsa.RSA.load_private_pem(key.to_pem())
    assert RSA.load_private_pem(key.to_pem()) == loaded
    assert RSA.load_public_der(
        key.public_key().to_der(format="pkcs1"), format="pkcs1"
    ) == (key.public_key())
    ciphertext = key.public_key().encrypt(b"m", scheme=RSA.OAEP_SHA256)
    assert loaded.decrypt(ciphertext, scheme=RSA.OAEP_SHA256) == b"m"


def test_types(key):
    public_key = key.public_key()
    for bad in ("text", bytearray(b"m"), None):
        with pytest.raises(TypeError):
            public_key.encrypt(bad, scheme=RSA.OAEP_SHA256)
    with pytest.raises(TypeError):
        public_key.encrypt(b"m", scheme=RSA.OAEP_SHA256, label="label")
    assert not hasattr(key, "encrypt")
    assert not hasattr(public_key, "decrypt")
    with pytest.raises(TypeError):
        public_key.encrypt(b"m", scheme=public_key)
    with pytest.raises(TypeError):
        public_key.encrypt(b"m", scheme=RSA.OAEP_SHA256, mgf1_hash="SHA1")
    with pytest.raises(TypeError):
        public_key.encrypt(b"m", b"label", scheme=RSA.OAEP_SHA256)
