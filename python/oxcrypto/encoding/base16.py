"""Constant-time Base16 (hex) encodings."""

from .._native import encoding as _encoding

BASE16 = _encoding.BASE16

__all__ = ["BASE16"]
