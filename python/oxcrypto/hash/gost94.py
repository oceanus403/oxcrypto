"""GOST R 34.11-94 digest algorithms."""

from .._native import hash as _hash

GOST94 = _hash.GOST94

__all__ = ["GOST94"]
