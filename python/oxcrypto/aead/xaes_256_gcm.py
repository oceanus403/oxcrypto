"""XAES-256-GCM authenticated encryption."""

from .._native import aead as _aead

XAES_256_GCM = _aead.XAES_256_GCM
Xaes256GcmKey = _aead.Xaes256GcmKey

__all__ = ["XAES_256_GCM", "Xaes256GcmKey"]
