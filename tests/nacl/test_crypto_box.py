import pytest
from oxcrypto import InvalidTag
from oxcrypto.nacl.crypto_box import (
    CRYPTO_BOX,
    CryptoBoxPrivateKey,
    CryptoBoxPublicKey,
)

from .vectors import VECTORS, check_key_contract

# Vectors: RustCrypto crypto_box 0.9.1 tests/lib.rs, adapted from PHP sodium_compat
# (libsodium-compatible) test vectors, including the crypto_box_seal vector.
V = VECTORS["crypto_box"]
NONCE = bytes.fromhex(V["nonce"])
PLAINTEXT = bytes.fromhex(V["plaintext"])
VARIANTS = [CRYPTO_BOX.XSALSA20POLY1305, CRYPTO_BOX.XCHACHA20POLY1305]


def keys(algorithm):
    alice = algorithm.load_private_bytes(bytes.fromhex(V["alice_secret_key"]))
    bob = algorithm.load_private_bytes(bytes.fromhex(V["bob_secret_key"]))
    return alice, bob


@pytest.mark.parametrize("name", ["XSALSA20POLY1305", "XCHACHA20POLY1305"])
def test_vectors(name):
    algorithm = getattr(CRYPTO_BOX, name)
    alice, bob = keys(algorithm)
    assert alice.public_key().to_bytes().hex() == V["alice_public_key"]
    assert bob.public_key().to_bytes().hex() == V["bob_public_key"]
    ciphertext = bytes.fromhex(V["ciphertext"][name])
    assert algorithm.encrypt(alice, bob.public_key(), NONCE, PLAINTEXT) == ciphertext
    assert algorithm.decrypt(bob, alice.public_key(), NONCE, ciphertext) == PLAINTEXT


def test_seal_vector():
    seal = V["seal"]
    algorithm = CRYPTO_BOX.XSALSA20POLY1305
    key = algorithm.load_private_bytes(bytes.fromhex(seal["secret_key"]))
    assert key.public_key().to_bytes().hex() == seal["public_key"]
    plaintext = bytes.fromhex(seal["plaintext"])
    ciphertext = bytes.fromhex(seal["ciphertext"])
    assert algorithm.decrypt_sealed(key, ciphertext) == plaintext
    sealed = algorithm.encrypt_sealed(key.public_key(), plaintext)
    assert len(sealed) == len(plaintext) + 48
    assert sealed != algorithm.encrypt_sealed(key.public_key(), plaintext)
    assert algorithm.decrypt_sealed(key, sealed) == plaintext
    with pytest.raises(InvalidTag):
        algorithm.decrypt_sealed(algorithm.generate(), sealed)
    with pytest.raises(InvalidTag):
        algorithm.decrypt_sealed(key, sealed[:-1] + bytes([sealed[-1] ^ 1]))
    with pytest.raises(InvalidTag):
        algorithm.decrypt_sealed(key, sealed[:47])


def test_seal_requires_xsalsa20poly1305():
    algorithm = CRYPTO_BOX.XCHACHA20POLY1305
    key = algorithm.generate()
    with pytest.raises(ValueError):
        algorithm.encrypt_sealed(key.public_key(), b"data")
    with pytest.raises(ValueError):
        algorithm.decrypt_sealed(key, bytes(64))


@pytest.mark.parametrize("algorithm", VARIANTS)
def test_contract(algorithm):
    check_key_contract(algorithm, CryptoBoxPrivateKey, CryptoBoxPublicKey)
    alice, bob = algorithm.generate(), algorithm.generate()
    ciphertext = algorithm.encrypt(alice, bob.public_key(), NONCE, PLAINTEXT)
    assert len(ciphertext) == len(PLAINTEXT) + 16
    assert algorithm.decrypt(bob, alice.public_key(), NONCE, ciphertext) == PLAINTEXT
    assert algorithm.decrypt(alice, bob.public_key(), NONCE, ciphertext) == PLAINTEXT
    with pytest.raises(InvalidTag):
        algorithm.decrypt(bob, bob.public_key(), NONCE, ciphertext)
    with pytest.raises(InvalidTag):
        algorithm.decrypt(bob, alice.public_key(), bytes(24), ciphertext)
    with pytest.raises(InvalidTag):
        algorithm.decrypt(bob, alice.public_key(), NONCE, ciphertext[:-1])
    for size in (0, 23, 25):
        with pytest.raises(ValueError):
            algorithm.encrypt(alice, bob.public_key(), bytes(size), PLAINTEXT)
    with pytest.raises(TypeError):
        algorithm.encrypt(alice, bob, NONCE, PLAINTEXT)
    with pytest.raises(TypeError):
        algorithm.encrypt(alice, bob.public_key(), NONCE, bytearray(PLAINTEXT))
