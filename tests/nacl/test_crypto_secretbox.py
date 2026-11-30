import pytest
from oxcrypto import InvalidTag
from oxcrypto.exchange.x25519 import X25519
from oxcrypto.kdf.hkdf import HKDF
from oxcrypto.nacl.crypto_secretbox import CRYPTO_SECRETBOX

from .vectors import VECTORS

# Vectors: RustCrypto crypto_secretbox 0.1.1 tests/lib.rs (XSalsa20Poly1305 from NaCl
# tests/secretbox.c and secretbox.out; XChaCha20Poly1305 generated with libsodium).
V = VECTORS["crypto_secretbox"]
KEY = bytes.fromhex(V["key"])
NONCE = bytes.fromhex(V["nonce"])
PLAINTEXT = bytes.fromhex(V["plaintext"])
VARIANTS = [CRYPTO_SECRETBOX.XSALSA20POLY1305, CRYPTO_SECRETBOX.XCHACHA20POLY1305]


@pytest.mark.parametrize("box", VARIANTS)
def test_opaque_key_round_trip(box):
    alice, bob = X25519.X25519.generate(), X25519.X25519.generate()
    sender = HKDF.SHA256.derive_secret(
        alice.exchange_secret(bob.public_key()), length=32
    )
    recipient = HKDF.SHA256.derive_secret(
        bob.exchange_secret(alice.public_key()), length=32
    )
    nonce = bytes(24)
    assert (
        box.decrypt(recipient, nonce, box.encrypt(sender, nonce, b"message"))
        == b"message"
    )


@pytest.mark.parametrize("name", ["XSALSA20POLY1305", "XCHACHA20POLY1305"])
def test_vectors(name):
    algorithm = getattr(CRYPTO_SECRETBOX, name)
    ciphertext = bytes.fromhex(V["ciphertext"][name])
    assert algorithm.encrypt(KEY, NONCE, PLAINTEXT) == ciphertext
    assert algorithm.decrypt(KEY, NONCE, ciphertext) == PLAINTEXT


@pytest.mark.parametrize("algorithm", VARIANTS)
def test_contract(algorithm):
    ciphertext = algorithm.encrypt(KEY, NONCE, b"")
    assert len(ciphertext) == 16
    assert algorithm.decrypt(KEY, NONCE, ciphertext) == b""
    ciphertext = algorithm.encrypt(KEY, NONCE, PLAINTEXT)
    for tampered in (
        bytes([ciphertext[0] ^ 1]) + ciphertext[1:],
        ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]),
        ciphertext[:15],
        b"",
    ):
        with pytest.raises(InvalidTag):
            algorithm.decrypt(KEY, NONCE, tampered)
    with pytest.raises(InvalidTag):
        algorithm.decrypt(bytes(32), NONCE, ciphertext)
    with pytest.raises(InvalidTag):
        algorithm.decrypt(KEY, bytes(24), ciphertext)
    for size in (0, 16, 31, 33):
        with pytest.raises(ValueError):
            algorithm.encrypt(bytes(size), NONCE, PLAINTEXT)
    for size in (0, 12, 23, 25):
        with pytest.raises(ValueError):
            algorithm.encrypt(KEY, bytes(size), PLAINTEXT)
    for bad in ("text", bytearray(32), memoryview(KEY), None):
        with pytest.raises(TypeError):
            algorithm.encrypt(bad, NONCE, PLAINTEXT)
        with pytest.raises(TypeError):
            algorithm.encrypt(KEY, bad, PLAINTEXT)
    with pytest.raises(TypeError):
        algorithm.encrypt(key=KEY, nonce=NONCE, plaintext=PLAINTEXT)


def test_variants_differ():
    outputs = {algorithm.encrypt(KEY, NONCE, PLAINTEXT) for algorithm in VARIANTS}
    assert len(outputs) == 2
    assert CRYPTO_SECRETBOX.XSALSA20POLY1305 != CRYPTO_SECRETBOX.XCHACHA20POLY1305
