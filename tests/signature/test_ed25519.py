import pytest
from oxcrypto.signature.ed25519 import ED25519, Ed25519PrivateKey, Ed25519PublicKey

from .keys import check_key_contract, load, pkcs8_v2

# Vectors: RFC 8032 section 7.1-7.3 and C2SP Wycheproof ed25519_test.json.
RFC8032 = [
    v
    for v in load("signature", "rfc8032.json")
    if v["algorithm"] in ("Ed25519", "Ed25519ph", "Ed25519ctx")
]
WYCHEPROOF = load("signature", "wycheproof_ed25519.json")
VARIANTS = {"Ed25519": ED25519.ED25519, "Ed25519ph": ED25519.ED25519PH}


@pytest.mark.parametrize("vector", RFC8032, ids=lambda v: v["algorithm"])
def test_rfc8032(vector):
    if vector["algorithm"] == "Ed25519ctx":
        key = ED25519.ED25519.load_private_bytes(bytes.fromhex(vector["secret"]))
        with pytest.raises(ValueError, match="context requires ED25519PH"):
            key.sign(bytes.fromhex(vector["message"]), context=b"foo")
        return
    algorithm = VARIANTS[vector["algorithm"]]
    private = algorithm.load_private_bytes(bytes.fromhex(vector["secret"]))
    public = private.public_key()
    message = bytes.fromhex(vector["message"])
    signature = bytes.fromhex(vector["signature"])
    assert public.to_bytes().hex() == vector["public"]
    assert private.sign(message) == signature
    assert public.verify(signature, message) is True
    assert public.verify(signature, message + b"\x00") is False
    tampered = bytes([signature[0] ^ 1]) + signature[1:]
    assert public.verify(tampered, message) is False


@pytest.mark.parametrize(
    "group", WYCHEPROOF["testGroups"], ids=lambda g: g["publicKey"]["pk"][:16]
)
def test_wycheproof(group):
    try:
        public = ED25519.ED25519.load_public_bytes(
            bytes.fromhex(group["publicKey"]["pk"])
        )
    except ValueError:
        assert all(test["result"] != "valid" for test in group["tests"])
        return
    for test in group["tests"]:
        valid = public.verify(bytes.fromhex(test["sig"]), bytes.fromhex(test["msg"]))
        # "acceptable": mixed-order public keys pass the RFC 8032 equation.
        if test["result"] != "acceptable":
            assert valid is (test["result"] == "valid"), test["tcId"]


def test_prehash_context():
    private = ED25519.ED25519PH.generate()
    public = private.public_key()
    signature = private.sign(b"message", context=b"ctx")
    assert public.verify(signature, b"message", context=b"ctx")
    assert not public.verify(signature, b"message")
    assert not public.verify(signature, b"message", context=b"other")
    assert ED25519.ED25519PH.generate().sign(b"m") != private.sign(b"m")
    pure = ED25519.ED25519.load_private_bytes(private.to_bytes())
    assert not public.verify(pure.sign(b"message"), b"message")
    assert pure != private
    with pytest.raises(ValueError):
        private.sign(b"message", context=bytes(256))
    with pytest.raises(ValueError):
        public.verify(signature, b"message", context=bytes(256))
    with pytest.raises(ValueError):
        pure.public_key().verify(signature, b"message", context=b"")


def test_verify_rejects_malformed_signatures():
    private = ED25519.ED25519.generate()
    public = private.public_key()
    signature = private.sign(b"message")
    assert public.verify(signature[:-1], b"message") is False
    assert public.verify(signature + b"\x00", b"message") is False
    with pytest.raises(TypeError):
        public.verify(bytearray(signature), b"message")
    with pytest.raises(TypeError):
        private.sign("message")


def test_invalid_public_key():
    with pytest.raises(ValueError):
        ED25519.ED25519.load_public_bytes(bytes.fromhex("02" + "00" * 30 + "80"))


@pytest.mark.parametrize("algorithm", [ED25519.ED25519, ED25519.ED25519PH])
def test_key_contract(algorithm):
    check_key_contract(algorithm, 32, 32)
    assert isinstance(algorithm.generate(), Ed25519PrivateKey)
    assert isinstance(algorithm.generate().public_key(), Ed25519PublicKey)


def _keys_flagged(flag):
    return [
        bytes.fromhex(group["publicKey"]["pk"])
        for group in WYCHEPROOF["testGroups"]
        if any(flag in test["flags"] for test in group["tests"])
    ]


def test_rejects_small_order_public_keys():
    # Deviation from RFC 8032 (which accepts them), matching Ed448: Wycheproof
    # SmallOrderPublicKey keys verify signatures without any signing secret.
    small = _keys_flagged("SmallOrderPublicKey")
    assert len(small) >= 5
    private = ED25519.ED25519.generate()
    spki_prefix = private.public_key().to_der()[:-32]
    for algorithm in (ED25519.ED25519, ED25519.ED25519PH):
        for public in small:
            for loader, encoding in (
                (algorithm.load_public_bytes, public),
                (algorithm.load_public_der, spki_prefix + public),
            ):
                with pytest.raises(ValueError):
                    loader(encoding)
            with pytest.raises(ValueError):
                algorithm.load_private_der(pkcs8_v2(private.to_der(), public))


def test_accepts_mixed_order_public_keys():
    mixed = _keys_flagged("MixedOrderPublicKey")
    assert mixed
    for public in mixed:
        assert ED25519.ED25519.load_public_bytes(public).to_bytes() == public
