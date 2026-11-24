"""Ed25519 signatures (RFC 8032)."""

from .._native import signature as _signature

ED25519 = _signature.ED25519
Ed25519PrivateKey = _signature.Ed25519PrivateKey
Ed25519PublicKey = _signature.Ed25519PublicKey

__all__ = ["ED25519", "Ed25519PrivateKey", "Ed25519PublicKey"]
