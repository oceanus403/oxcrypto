"""Threefish block cipher with a zero tweak."""

from .._native import cipher as _cipher

THREEFISH = _cipher.THREEFISH

__all__ = ["THREEFISH"]
