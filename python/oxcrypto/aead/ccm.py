"""AES-CCM authenticated encryption."""

from .._native import aead as _aead

AES_CCM = _aead.AES_CCM
AesCcmKey = _aead.AesCcmKey

__all__ = ["AES_CCM", "AesCcmKey"]
