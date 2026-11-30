"""XAES-256-GCM authenticated encryption."""

from .._native import aead as _aead

XAES_256_GCM = _aead.XAES_256_GCM
XAES256GCMKey = _aead.XAES256GCMKey

__all__ = ["XAES_256_GCM", "XAES256GCMKey"]
