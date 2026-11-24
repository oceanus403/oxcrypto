"""crypto_box public-key authenticated encryption."""

from .._native import nacl as _nacl

CRYPTO_BOX = _nacl.CRYPTO_BOX
CryptoBoxPrivateKey = _nacl.CryptoBoxPrivateKey
CryptoBoxPublicKey = _nacl.CryptoBoxPublicKey

__all__ = ["CRYPTO_BOX", "CryptoBoxPrivateKey", "CryptoBoxPublicKey"]
