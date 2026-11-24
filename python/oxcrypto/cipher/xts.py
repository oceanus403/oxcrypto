"""XTS mode for 128-bit block ciphers."""

from .._native import cipher as _cipher

XTS = _cipher.XTS

__all__ = ["XTS"]
