import pytest
from oxcrypto.exchange.x448 import X448, X448PrivateKey, X448PublicKey

from .keys import check_key_contract, load

# Vectors: RFC 7748 sections 5.2 and 6.2, C2SP Wycheproof x448_test.json,
# x448_asn_test.json and x448_pem_test.json.
RFC7748 = load("exchange", "rfc7748.json")["X448"]
ALGORITHM = X448.X448


def exchange(private, public):
    return ALGORITHM.load_private_bytes(private).exchange(
        ALGORITHM.load_public_bytes(public)
    )


@pytest.mark.parametrize("vector", RFC7748["functions"])
def test_rfc7748_function(vector):
    output = exchange(bytes.fromhex(vector["scalar"]), bytes.fromhex(vector["u"]))
    assert output.hex() == vector["output"]


def test_rfc7748_iterations():
    k = u = (5).to_bytes(56, "little")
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
            "wycheproof_x448.json",
            "load_private_bytes",
            "load_public_bytes",
            bytes.fromhex,
        ),
        (
            "wycheproof_x448_asn.json",
            "load_private_der",
            "load_public_der",
            bytes.fromhex,
        ),
        ("wycheproof_x448_pem.json", "load_private_pem", "load_public_pem", str.encode),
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
                # Rejected: malformed encodings and low-order public keys.
                assert test["result"] != "valid" or "LowOrderPublic" in test["flags"]
                continue
            assert test["result"] != "invalid", test["tcId"]
            assert shared.hex() == test["shared"], test["tcId"]


def test_rejects_low_order_public_key():
    for point in (bytes(56), (1).to_bytes(56, "little")):
        with pytest.raises(ValueError, match="low-order"):
            ALGORITHM.load_public_bytes(point)


def test_wrong_types():
    private = ALGORITHM.generate()
    with pytest.raises(TypeError):
        private.exchange(private.public_key().to_bytes())
    with pytest.raises(TypeError):
        private.exchange(private)


def test_key_contract():
    check_key_contract(ALGORITHM, 56, 56)
    assert isinstance(ALGORITHM.generate(), X448PrivateKey)
    assert isinstance(ALGORITHM.generate().public_key(), X448PublicKey)


def test_noncanonical_public_keys_are_reduced():
    # RFC 7748 section 5: u-coordinates >= p are accepted and reduced modulo p.
    tests = [
        test
        for group in load("exchange", "wycheproof_x448.json")["testGroups"]
        for test in group["tests"]
        if "NonCanonicalPublic" in test["flags"]
        and "ZeroSharedSecret" not in test["flags"]
    ]
    assert tests
    for test in tests:
        shared = exchange(bytes.fromhex(test["private"]), bytes.fromhex(test["public"]))
        assert shared.hex() == test["shared"], test["tcId"]


P = 2**448 - 2**224 - 1
Q = 2**446 - 0x8335DC163BB124B65129C96FDE933D8D723A70AADC873D6D54A7BB0D


def test_rejects_noncanonical_low_order_public_keys():
    # u = p and p + 1 reduce to the low-order points 0 and 1 (Wycheproof x448 tcId 71).
    private = ALGORITHM.generate()
    for u in (P, P + 1):
        with pytest.raises(ValueError):
            private.exchange(ALGORITHM.load_public_bytes(u.to_bytes(56, "little")))


def test_rejects_private_key_with_identity_public_key():
    # 4q is unchanged by clamping and is a multiple of the base point order.
    with pytest.raises(ValueError):
        ALGORITHM.load_private_bytes((4 * Q).to_bytes(56, "little"))
