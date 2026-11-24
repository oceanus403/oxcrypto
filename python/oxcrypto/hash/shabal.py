"""Shabal digest algorithms."""

from .._native import hash as _hash

SHABAL = _hash.SHABAL

__all__ = ["SHABAL"]
