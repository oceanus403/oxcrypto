"""BelT block cipher."""

from .._native import cipher as _cipher

BELT_BLOCK = _cipher.BELT_BLOCK

__all__ = ["BELT_BLOCK"]
