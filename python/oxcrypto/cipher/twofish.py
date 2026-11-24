"""Twofish block cipher."""

from .._native import cipher as _cipher

TWOFISH = _cipher.TWOFISH

__all__ = ["TWOFISH"]
