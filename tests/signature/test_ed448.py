import pytest
from oxcrypto.signature.ed448 import ED448, Ed448PrivateKey, Ed448PublicKey

from .keys import check_key_contract, load

# Vectors: RFC 8032 sections 7.4-7.5 and C2SP Wycheproof ed448_test.json.
RFC8032 = [
    v
    for v in load("signature", "rfc8032.json")
    if v["algorithm"] in ("Ed448", "Ed448ph")
]
WYCHEPROOF = load("signature", "wycheproof_ed448.json")
VARIANTS = {"Ed448": ED448.ED448, "Ed448ph": ED448.ED448PH}


@pytest.mark.parametrize("vector", RFC8032, ids=lambda v: v["algorithm"])
def test_rfc8032(vector):
    algorithm = VARIANTS[vector["algorithm"]]
    private = algorithm.load_private_bytes(bytes.fromhex(vector["secret"]))
    public = private.public_key()
    message = bytes.fromhex(vector["message"])
    context = bytes.fromhex(vector["context"])
    signature = bytes.fromhex(vector["signature"])
    assert public.to_bytes().hex() == vector["public"]
    assert private.sign(message, context=context) == signature
    assert public.verify(signature, message, context=context) is True
    assert public.verify(signature, message, context=context + b"\x00") is False
    assert public.verify(signature, message + b"\x00", context=context) is False


@pytest.mark.parametrize(
    "group", WYCHEPROOF["testGroups"], ids=lambda g: g["publicKey"]["pk"][:16]
)
def test_wycheproof(group):
    try:
        public = ED448.ED448.load_public_bytes(bytes.fromhex(group["publicKey"]["pk"]))
    except ValueError:
        assert all(test["result"] != "valid" for test in group["tests"])
        return
    for test in group["tests"]:
        valid = public.verify(bytes.fromhex(test["sig"]), bytes.fromhex(test["msg"]))
        if test["result"] != "acceptable":
            assert valid is (test["result"] == "valid"), test["tcId"]


def test_context():
    private = ED448.ED448.generate()
    public = private.public_key()
    assert private.sign(b"m") == private.sign(b"m", context=b"")
    signature = private.sign(b"m", context=b"ctx")
    assert public.verify(signature, b"m", context=b"ctx")
    assert not public.verify(signature, b"m")
    prehash = ED448.ED448PH.load_private_bytes(private.to_bytes())
    assert not prehash.public_key().verify(signature, b"m", context=b"ctx")
    assert prehash != private
    for algorithm in (ED448.ED448, ED448.ED448PH):
        key = algorithm.generate()
        with pytest.raises(ValueError):
            key.sign(b"m", context=bytes(256))
        for signature in (b"", bytes(114)):
            with pytest.raises(ValueError, match="context"):
                key.public_key().verify(signature, b"m", context=bytes(256))


def test_verify_rejects_malformed_signatures():
    private = ED448.ED448.generate()
    public = private.public_key()
    signature = private.sign(b"message")
    assert public.verify(signature[:-1], b"message") is False
    assert public.verify(signature + b"\x00", b"message") is False
    with pytest.raises(TypeError):
        public.verify(signature, "message")


def test_invalid_public_key():
    identity = bytes([1]) + bytes(56)
    with pytest.raises(ValueError):
        ED448.ED448.load_public_bytes(identity)
    public = ED448.ED448.generate().public_key().to_bytes()
    with pytest.raises(ValueError):
        ED448.ED448.load_public_bytes(public[:56] + bytes([public[56] | 1]))


@pytest.mark.parametrize("algorithm", [ED448.ED448, ED448.ED448PH])
def test_key_contract(algorithm):
    check_key_contract(algorithm, 57, 57)
    assert isinstance(algorithm.generate(), Ed448PrivateKey)
    assert isinstance(algorithm.generate().public_key(), Ed448PublicKey)


UNUSED_BITS = [1 << bit for bit in range(7)]  # bits 448-454 of a 57-byte encoding


def _set_bit(encoding, mask):
    return encoding[:56] + bytes([encoding[56] | mask]) + encoding[57:]


def test_wycheproof_unused_bits_in_r():
    # tcId 63 sets bit 448 of R, which RFC 8032 section 5.2.3 requires to be zero.
    group, test = next(
        (g, t) for g in WYCHEPROOF["testGroups"] for t in g["tests"] if t["tcId"] == 63
    )
    assert test["result"] == "invalid"
    public = ED448.ED448.load_public_bytes(bytes.fromhex(group["publicKey"]["pk"]))
    signature = bytes.fromhex(test["sig"])
    assert signature[56] & 0x7F
    assert public.verify(signature, bytes.fromhex(test["msg"])) is False


@pytest.mark.parametrize("algorithm", VARIANTS.values())
@pytest.mark.parametrize("mask", UNUSED_BITS)
def test_rejects_unused_bits(algorithm, mask):
    vector = next(v for v in RFC8032 if v["algorithm"] == "Ed448")
    public = bytes.fromhex(vector["public"])
    for loader, encoding in (
        (algorithm.load_public_bytes, public),
        (algorithm.load_public_der, algorithm.load_public_bytes(public).to_der()),
    ):
        assert encoding.endswith(public)
        with pytest.raises(ValueError):
            loader(encoding[:-57] + _set_bit(encoding[-57:], mask))
    private = algorithm.load_private_bytes(bytes.fromhex(vector["secret"]))
    signature = private.sign(b"m")
    assert private.public_key().verify(signature, b"m") is True
    assert private.public_key().verify(_set_bit(signature, mask), b"m") is False
