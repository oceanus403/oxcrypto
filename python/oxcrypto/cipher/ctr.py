"""Counter mode."""

from .._native import cipher as _cipher

CTR = _cipher.CTR

__all__ = ["CTR"]
