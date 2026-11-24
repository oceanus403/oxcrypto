"""Poly1305 one-time authenticator."""

from .._native import universal_hash as _universal_hash

POLY1305 = _universal_hash.POLY1305

__all__ = ["POLY1305"]
