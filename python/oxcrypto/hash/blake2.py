"""BLAKE2 digest algorithms."""

from .._native import hash as _hash

BLAKE2 = _hash.BLAKE2

__all__ = ["BLAKE2"]
