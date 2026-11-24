"""BIP-32 hierarchical deterministic keys over secp256k1."""

from .._native import hd as _hd

BIP32 = _hd.BIP32
ExtendedPrivateKey = _hd.ExtendedPrivateKey
ExtendedPublicKey = _hd.ExtendedPublicKey

__all__ = ["BIP32", "ExtendedPrivateKey", "ExtendedPublicKey"]
