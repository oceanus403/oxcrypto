"""Streamlined NTRU Prime key encapsulation."""

from .._native import kem as _kem

SNTRUP = _kem.SNTRUP
SntrupPrivateKey = _kem.SntrupPrivateKey
SntrupPublicKey = _kem.SntrupPublicKey

__all__ = ["SNTRUP", "SntrupPrivateKey", "SntrupPublicKey"]
