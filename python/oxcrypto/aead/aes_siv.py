"""AES-SIV deterministic authenticated encryption (RFC 5297)."""

from .._native import aead as _aead

AES_SIV = _aead.AES_SIV
AESSIVKey = _aead.AESSIVKey

__all__ = ["AES_SIV", "AESSIVKey"]
