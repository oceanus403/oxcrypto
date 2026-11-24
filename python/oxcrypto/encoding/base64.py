"""Constant-time Base64 encodings."""

from .._native import encoding as _encoding

BASE64 = _encoding.BASE64

__all__ = ["BASE64"]
