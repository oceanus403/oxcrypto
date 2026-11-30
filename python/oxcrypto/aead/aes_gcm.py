"""AES-GCM authenticated encryption."""

from .._native import aead as _aead

AES_GCM = _aead.AES_GCM
AESGCMKey = _aead.AESGCMKey

__all__ = ["AES_GCM", "AESGCMKey"]
