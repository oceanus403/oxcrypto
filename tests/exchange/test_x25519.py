import pytest
from oxcrypto.exchange.x25519 import X25519, X25519PrivateKey, X25519PublicKey

from .keys import check_key_contract, load

# Vectors: RFC 7748 sections 5.2 and 6.1, C2SP Wycheproof x25519_test.json,
# x25519_asn_test.json and x25519_pem_test.json.
RFC7748 = load("exchange", "rfc7748.json")["X25519"]
ALGORITHM = X25519.X25519


def exchange(private, public):
    return ALGORITHM.load_private_bytes(private).exchange(
        ALGORITHM.load_public_bytes(public)
    )


@pytest.mark.parametrize("vector", RFC7748["functions"])
def test_rfc7748_function(vector):
    output = exchange(bytes.fromhex(vector["scalar"]), bytes.fromhex(vector["u"]))
    assert output.hex() == vector["output"]


def test_rfc7748_iterations():
    k = u = (9).to_bytes(32, "little")
    for count in range(1, 1001):
        k, u = exchange(k, u), k
        if str(count) in RFC7748["iterations"]:
            assert k.hex() == RFC7748["iterations"][str(count)]


def test_rfc7748_diffie_hellman():
    dh = {name: bytes.fromhex(value) for name, value in RFC7748["dh"].items()}
    alice = ALGORITHM.load_private_bytes(dh["alice_private"])
    bob = ALGORITHM.load_private_bytes(dh["bob_private"])
    assert alice.public_key().to_bytes() == dh["alice_public"]
    assert bob.public_key().to_bytes() == dh["bob_public"]
    assert alice.exchange(bob.public_key()) == dh["shared"]
    assert bob.exchange(alice.public_key()) == dh["shared"]


@pytest.mark.parametrize(
    ("name", "load_private", "load_public", "decode"),
    [
        (
            "wycheproof_x25519.json",
            "load_private_bytes",
            "load_public_bytes",
            bytes.fromhex,
        ),
        (
            "wycheproof_x25519_asn.json",
            "load_private_der",
            "load_public_der",
            bytes.fromhex,
        ),
        (
            "wycheproof_x25519_pem.json",
            "load_private_pem",
            "load_public_pem",
            str.encode,
        ),
    ],
)
def test_wycheproof(name, load_private, load_public, decode):
    for group in load("exchange", name)["testGroups"]:
        for test in group["tests"]:
            try:
                private = getattr(ALGORITHM, load_private)(decode(test["private"]))
                public = getattr(ALGORITHM, load_public)(decode(test["public"]))
                shared = private.exchange(public)
            except ValueError:
                # Rejected: malformed encodings, and all-zero shared secrets.
                assert test["result"] != "valid" or "ZeroSharedSecret" in test["flags"]
                continue
            assert test["result"] != "invalid", test["tcId"]
            assert shared.hex() == test["shared"], test["tcId"]


def test_rejects_zero_shared_secret():
    with pytest.raises(ValueError, match="all zero"):
        exchange(bytes(range(32)), bytes(32))


def test_wrong_types():
    private = ALGORITHM.generate()
    with pytest.raises(TypeError):
        private.exchange(private.public_key().to_bytes())
    with pytest.raises(TypeError):
        private.exchange(private)


def test_key_contract():
    check_key_contract(ALGORITHM, 32, 32)
    assert isinstance(ALGORITHM.generate(), X25519PrivateKey)
    assert isinstance(ALGORITHM.generate().public_key(), X25519PublicKey)


def test_noncanonical_public_keys_are_reduced():
    # RFC 7748 section 5: u-coordinates >= p are accepted and reduced modulo p.
    tests = [
        test
        for group in load("exchange", "wycheproof_x25519.json")["testGroups"]
        for test in group["tests"]
        if "NonCanonicalPublic" in test["flags"]
        and "ZeroSharedSecret" not in test["flags"]
    ]
    assert tests
    for test in tests:
        shared = exchange(bytes.fromhex(test["private"]), bytes.fromhex(test["public"]))
        assert shared.hex() == test["shared"], test["tcId"]


@pytest.mark.parametrize("vector", RFC7748["functions"])
def test_masks_high_bit(vector):
    # RFC 7748 section 5: X25519 (not X448) masks bit 255 of the u-coordinate.
    u = bytearray(bytes.fromhex(vector["u"]))
    u[31] ^= 0x80
    output = exchange(bytes.fromhex(vector["scalar"]), bytes(u))
    assert output.hex() == vector["output"]
