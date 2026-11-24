"""Base32 encodings backed by the constant-time ``base32ct`` crate."""

from .._native import encoding as _encoding

BASE32 = _encoding.BASE32

__all__ = ["BASE32"]
