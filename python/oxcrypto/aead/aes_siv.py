"""AES-SIV authenticated encryption."""

from .._native import aead as _aead

AES_SIV = _aead.AES_SIV
AesSivKey = _aead.AesSivKey

__all__ = ["AES_SIV", "AesSivKey"]
