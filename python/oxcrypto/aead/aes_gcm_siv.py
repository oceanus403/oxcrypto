"""AES-GCM-SIV authenticated encryption."""

from .._native import aead as _aead

AES_GCM_SIV = _aead.AES_GCM_SIV
AESGCMSIVKey = _aead.AESGCMSIVKey

__all__ = ["AES_GCM_SIV", "AESGCMSIVKey"]
