"""HMAC-based extract-and-expand key derivation (RFC 5869)."""

from .._native import kdf as _kdf

HKDF = _kdf.HKDF

__all__ = ["HKDF"]
