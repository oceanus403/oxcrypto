"""Ed448 signatures (RFC 8032)."""

from .._native import signature as _signature

ED448 = _signature.ED448
Ed448PrivateKey = _signature.Ed448PrivateKey
Ed448PublicKey = _signature.Ed448PublicKey

__all__ = ["ED448", "Ed448PrivateKey", "Ed448PublicKey"]
