"""ECDSA over RustCrypto elliptic curves."""

from .._native import signature as _signature

ECDSA = _signature.ECDSA
ECDSAPrivateKey = _signature.ECDSAPrivateKey
ECDSAPublicKey = _signature.ECDSAPublicKey

__all__ = ["ECDSA", "ECDSAPrivateKey", "ECDSAPublicKey"]
