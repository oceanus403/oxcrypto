import json
from pathlib import Path

import pytest
from oxcrypto import InvalidTag, SecretBytes
from oxcrypto.cose.encrypt import COSE_ENC
from oxcrypto.cose.key import COSE_KEY
from oxcrypto.cose.mac import COSE_MAC
from oxcrypto.cose.sign import COSE_SIGN, sign
from oxcrypto.exchange.x25519 import X25519
from oxcrypto.jose.jwk import JWK
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed25519 import ED25519
from oxcrypto.signature.ml_dsa import ML_DSA
from oxcrypto.signature.rsa import RSA

DATA = Path(__file__).parents[1] / "data"


def load(family, name):
    return json.loads((DATA / family / name).read_text(encoding="utf-8"))


# Vectors: cose-wg/Examples with a protected alg and direct keys.
EXAMPLES = load("cose", "examples.json")
KEY = b"k" * 32


def key_for(vector):
    text = json.dumps(vector["key"])
    kty, crv = vector["key"]["kty"], vector["key"].get("crv")
    if kty == "oct":
        return JWK.OCT.load_private(text)
    selector = {"EC": JWK.ECDSA, "RSA": JWK.RSA}.get(kty) or (
        JWK.ED25519 if crv == "Ed25519" else JWK.ED448
    )
    return selector.load_public(text)


@pytest.mark.parametrize("vector", EXAMPLES, ids=lambda v: v["source"])
def test_examples(vector):
    message, aad, key = (
        bytes.fromhex(vector["cbor"]),
        bytes.fromhex(vector["external_aad"]),
        key_for(vector),
    )
    structure = vector["structure"]
    if structure in ("Sign1", "Sign"):
        selector = getattr(COSE_SIGN, vector["alg"])
        decode = selector.decode1 if structure == "Sign1" else selector.decode
        verify = selector.verify1 if structure == "Sign1" else selector.verify
    elif structure == "Mac0":
        selector = getattr(COSE_MAC, vector["alg"])
        decode, verify = selector.decode0, selector.verify0
    else:
        selector = getattr(COSE_ENC, vector["alg"])
        decode, verify = selector.decrypt0, None
    if vector["fail"]:
        with pytest.raises(ValueError):
            decode(message, key, associated_data=aad)
        return
    assert decode(message, key, associated_data=aad) == bytes.fromhex(
        vector["plaintext"]
    )
    if verify:
        assert verify(message, key, associated_data=aad) is True
        assert verify(message, key, associated_data=aad + b"x") is False


@pytest.mark.parametrize(
    ("selector", "private"),
    [
        (COSE_SIGN.ES384, ECDSA.P384.generate()),
        (COSE_SIGN.EDDSA, ED25519.ED25519.generate()),
        (COSE_SIGN.PS256, RSA.generate(bits=2048)),
    ],
)
def test_sign_round_trip(selector, private):
    public = private.public_key()
    message = selector.sign1(b"payload", private, associated_data=b"aad", kid=b"1")
    assert message[0] == 0xD2
    assert selector.decode1(message, public, associated_data=b"aad") == b"payload"
    assert selector.verify1(message, public) is False
    multi = sign(
        b"payload",
        [(selector, private, b"1"), (COSE_SIGN.ES256, ECDSA.P256.generate(), None)],
    )
    assert selector.decode(multi, public) == b"payload"
    with pytest.raises(InvalidTag, match="tag"):
        selector.decode1(multi, public)
    assert selector.verify1(multi, public) is False


def test_algorithm_confusion():
    tagged = COSE_MAC.HMAC_256_256.mac0(b"p", KEY)
    with pytest.raises(InvalidTag, match="not the expected"):
        COSE_MAC.HMAC_256_64.decode0(tagged, KEY)
    assert COSE_MAC.HMAC_512_512.verify0(tagged, KEY * 2) is False
    ecdsa = ECDSA.P256.generate()
    signed = COSE_SIGN.ES256.sign1(b"p", ecdsa)
    with pytest.raises(TypeError):
        COSE_SIGN.ES256.verify1(signed, KEY)
    with pytest.raises(TypeError):
        COSE_SIGN.EDDSA.verify1(signed, ecdsa.public_key())
    # A signature over the same structure must not pass as a MAC (different context string).
    with pytest.raises(InvalidTag):
        COSE_MAC.HMAC_256_256.decode0(signed, KEY)
    assert COSE_MAC.HMAC_256_256.verify0(signed, KEY) is False
    with pytest.raises(ValueError, match="at least 32"):
        COSE_MAC.HMAC_256_256.verify0(signed, b"short")
    with pytest.raises(ValueError, match="P-384"):
        COSE_SIGN.ES384.sign1(b"p", ecdsa)


def test_unprotected_alg_rejected():
    # cose-wg sign1-tests/sign-pass-01 carries alg only in the unprotected header.
    message = bytes.fromhex(
        "d28441a0a201260442313154546869732069732074686520636f6e74656e742e584087db0d2e5571843b78ac33ecb2830df7"
        "b6e0a4d5b7376de336b23c591c90c425317e56127fbe04370097ce347087b233bf722b64072beb4486bda4031d27244f"
    )
    key = JWK.ECDSA.load_public(
        '{"kty":"EC","crv":"P-256","x":"usWxHK2PmfnHKwXPS54m0kTcGJ90UiglWiGahtagnv8",'
        '"y":"IBOL-C3BttVivg-lSreASjpkttcsz-1rb7btKLv8EX4"}'
    )
    with pytest.raises(InvalidTag, match="protected"):
        COSE_SIGN.ES256.decode1(message, key)


@pytest.mark.parametrize(
    "selector",
    [COSE_ENC.A128GCM, COSE_ENC.A192GCM, COSE_ENC.A256GCM, COSE_ENC.CHACHA20_POLY1305],
)
def test_encrypt_round_trip(selector):
    key = bytes(range(selector.value if selector.value < 4 else 32))[
        : {1: 16, 2: 24, 3: 32}.get(selector.value, 32)
    ]
    key = key.ljust({1: 16, 2: 24, 3: 32}.get(selector.value, 32), b"\x01")
    message = selector.encrypt0(b"secret", key, associated_data=b"a", kid=b"k")
    assert message[0] == 0xD0
    assert selector.decrypt0(message, key, associated_data=b"a") == b"secret"
    with pytest.raises(InvalidTag):
        selector.decrypt0(message, key)
    with pytest.raises(InvalidTag):
        selector.decrypt0(
            message[:-1] + bytes([message[-1] ^ 1]), key, associated_data=b"a"
        )
    with pytest.raises(TypeError):
        selector.encrypt0(b"x", "key")


def test_cose_key_round_trips():
    for selector, key in [
        (COSE_KEY.ECDSA, ECDSA.P521.generate()),
        (COSE_KEY.ED25519, ED25519.ED25519.generate()),
        (COSE_KEY.X25519, X25519.X25519.generate()),
    ]:
        data = selector.dump(key)
        assert selector.dump(selector.load_private(data)) == data
        public = selector.dump(key.public_key())
        assert selector.dump(selector.load_public(public)) == public
        assert selector.dump(selector.load_public(data)) == public
    assert COSE_KEY.SYMMETRIC.load_private(COSE_KEY.SYMMETRIC.dump(KEY)) == KEY
    assert COSE_KEY.SYMMETRIC.dump(KEY) == bytes.fromhex("a2010420") + b"\x58\x20" + KEY
    with pytest.raises(ValueError, match="kty"):
        COSE_KEY.ECDSA.load_public(COSE_KEY.SYMMETRIC.dump(KEY))
    with pytest.raises(ValueError):
        COSE_KEY.ED25519.load_public(
            COSE_KEY.X25519.dump(X25519.X25519.generate().public_key())
        )


@pytest.mark.parametrize(
    ("selector", "encoded"),
    [
        (COSE_KEY.ED25519, "a301012006235820"),
        (COSE_KEY.ECDSA, "a301022001235820"),
    ],
)
def test_compact_private_key(selector, encoded):
    private = bytes.fromhex(encoded) + (1).to_bytes(32, "big")
    key = selector.load_private(private)
    assert selector.dump(selector.load_private(selector.dump(key))) == selector.dump(
        key
    )


def test_reject_prehash_key_export():
    key = ED25519.ED25519PH.generate()
    for value in (key, key.public_key()):
        with pytest.raises(ValueError, match="pure Ed25519"):
            COSE_KEY.ED25519.dump(value)


@pytest.mark.parametrize("name", ["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"])
def test_ml_dsa(name):
    algorithm, key = getattr(COSE_SIGN, name), getattr(ML_DSA, name).generate()
    public = key.public_key()
    message = algorithm.sign1(b"payload", key)
    assert algorithm.decode1(message, public) == b"payload"
    assert not algorithm.verify1(message, public, associated_data=b"other")
    assert COSE_KEY.ML_DSA.load_private(COSE_KEY.ML_DSA.dump(key)) == key
    assert COSE_KEY.ML_DSA.load_public(COSE_KEY.ML_DSA.dump(public)) == public
    # {1: 7, 3: alg, -1: pub, -2: priv}, alg -48/-49/-50 as a one-byte negative.
    prefix = bytes([0xA4, 1, 7, 3, 0x38, -algorithm.value - 1, 0x20, 0x59])
    assert COSE_KEY.ML_DSA.dump(key).startswith(prefix)
    other = ML_DSA.ML_DSA_44 if name != "ML_DSA_44" else ML_DSA.ML_DSA_65
    with pytest.raises(ValueError):
        algorithm.sign1(b"payload", other.generate())


def test_symmetric_secrets():
    secret = SecretBytes.from_bytes(bytes(32))
    encoded = COSE_KEY.SYMMETRIC.dump(secret)
    assert encoded == COSE_KEY.SYMMETRIC.dump(bytes(32))
    assert COSE_KEY.SYMMETRIC.dump(COSE_KEY.SYMMETRIC.load_secret(encoded)) == encoded
    with pytest.raises(ValueError):
        COSE_KEY.ECDSA.load_secret(encoded)
