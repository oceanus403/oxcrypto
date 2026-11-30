"""HQC key encapsulation."""

from .._native import kem as _kem

HQC = _kem.HQC
HQCPrivateKey = _kem.HQCPrivateKey
HQCPublicKey = _kem.HQCPublicKey

__all__ = ["HQC", "HQCPrivateKey", "HQCPublicKey"]
