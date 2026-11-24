"""GHASH universal hash."""

from .._native import universal_hash as _universal_hash

GHASH = _universal_hash.GHASH

__all__ = ["GHASH"]
