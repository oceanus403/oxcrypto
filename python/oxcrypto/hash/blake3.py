"""BLAKE3 digest algorithms."""

from .._native import hash as _hash

BLAKE3 = _hash.BLAKE3

__all__ = ["BLAKE3"]
