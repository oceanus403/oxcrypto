"""FrodoKEM and eFrodoKEM key encapsulation."""

from .._native import kem as _kem

FRODOKEM = _kem.FRODOKEM
FrodoKEMPrivateKey = _kem.FrodoKEMPrivateKey
FrodoKEMPublicKey = _kem.FrodoKEMPublicKey

__all__ = ["FRODOKEM", "FrodoKEMPrivateKey", "FrodoKEMPublicKey"]
