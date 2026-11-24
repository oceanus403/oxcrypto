"""HQC key encapsulation."""

from .._native import kem as _kem

HQC = _kem.HQC
HqcPrivateKey = _kem.HqcPrivateKey
HqcPublicKey = _kem.HqcPublicKey

__all__ = ["HQC", "HqcPrivateKey", "HqcPublicKey"]
