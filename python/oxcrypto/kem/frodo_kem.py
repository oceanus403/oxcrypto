"""FrodoKEM and eFrodoKEM key encapsulation."""

from .._native import kem as _kem

FRODOKEM = _kem.FRODOKEM
FrodoKemPrivateKey = _kem.FrodoKemPrivateKey
FrodoKemPublicKey = _kem.FrodoKemPublicKey

__all__ = ["FRODOKEM", "FrodoKemPrivateKey", "FrodoKemPublicKey"]
