"""AES-OCB3 authenticated encryption."""

from .._native import aead as _aead

AES_OCB3 = _aead.AES_OCB3
AesOcb3Key = _aead.AesOcb3Key

__all__ = ["AES_OCB3", "AesOcb3Key"]
