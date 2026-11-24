"""FF1 format-preserving encryption."""

from .._native import cipher as _cipher

FF1 = _cipher.FF1

__all__ = ["FF1"]
