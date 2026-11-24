"""DSA signatures (FIPS 186-4, legacy) with deterministic RFC 6979 nonces."""

from .._native import signature as _signature

DSA = _signature.DSA
DSAPrivateKey = _signature.DSAPrivateKey
DSAPublicKey = _signature.DSAPublicKey

__all__ = ["DSA", "DSAPrivateKey", "DSAPublicKey"]
