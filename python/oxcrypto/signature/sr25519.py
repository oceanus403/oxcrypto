"""sr25519 Schnorr signatures over ristretto255 (schnorrkel)."""

from .._native import signature as _signature

SR25519 = _signature.SR25519
Sr25519PrivateKey = _signature.Sr25519PrivateKey
Sr25519PublicKey = _signature.Sr25519PublicKey

__all__ = ["SR25519", "Sr25519PrivateKey", "Sr25519PublicKey"]
