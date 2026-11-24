"""BelT counter mode."""

from .._native import cipher as _cipher

BELT_CTR = _cipher.BELT_CTR

__all__ = ["BELT_CTR"]
