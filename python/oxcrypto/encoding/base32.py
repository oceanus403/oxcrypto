"""Constant-time Base32 encodings."""

from .._native import encoding as _encoding

BASE32 = _encoding.BASE32

__all__ = ["BASE32"]
