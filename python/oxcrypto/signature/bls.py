"""BLS signatures (draft-irtf-cfrg-bls-signature, proof-of-possession scheme)."""

from .._native import signature as _signature

BLS = _signature.BLS
BLSPrivateKey = _signature.BLSPrivateKey
BLSPublicKey = _signature.BLSPublicKey

__all__ = ["BLS", "BLSPrivateKey", "BLSPublicKey"]
