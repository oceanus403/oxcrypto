"""FN-DSA lattice-based digital signatures (draft FIPS 206, experimental)."""

from .._native import signature as _signature

FN_DSA = _signature.FN_DSA
FNDSAPrivateKey = _signature.FNDSAPrivateKey
FNDSAPublicKey = _signature.FNDSAPublicKey

__all__ = ["FN_DSA", "FNDSAPrivateKey", "FNDSAPublicKey"]
