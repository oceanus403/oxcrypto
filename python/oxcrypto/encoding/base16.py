"""Base16 (hex) encodings backed by the constant-time ``base16ct`` crate."""

from .._native import encoding as _encoding

BASE16 = _encoding.BASE16

__all__ = ["BASE16"]
