"""Elliptic-curve Diffie-Hellman over RustCrypto elliptic curves."""

from .._native import exchange as _exchange

ECDH = _exchange.ECDH
ECDHPrivateKey = _exchange.ECDHPrivateKey
ECDHPublicKey = _exchange.ECDHPublicKey

__all__ = ["ECDH", "ECDHPrivateKey", "ECDHPublicKey"]
