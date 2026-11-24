"""BIP 340 Schnorr signatures over secp256k1."""

from .._native import signature as _signature

SCHNORR = _signature.SCHNORR
SchnorrPrivateKey = _signature.SchnorrPrivateKey
SchnorrPublicKey = _signature.SchnorrPublicKey

__all__ = ["SCHNORR", "SchnorrPrivateKey", "SchnorrPublicKey"]
