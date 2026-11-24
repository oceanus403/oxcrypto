"""Base64 encodings backed by the constant-time ``base64ct`` crate."""

from .._native import encoding as _encoding

BASE64 = _encoding.BASE64

__all__ = ["BASE64"]
