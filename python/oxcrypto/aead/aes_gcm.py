"""AES-GCM authenticated encryption."""

from .._native import aead as _aead

AES_GCM = _aead.AES_GCM
AesGcmKey = _aead.AesGcmKey

__all__ = ["AES_GCM", "AesGcmKey"]
