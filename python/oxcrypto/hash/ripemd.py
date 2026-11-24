"""RIPEMD digest algorithms."""

from .._native import hash as _hash

RIPEMD = _hash.RIPEMD

__all__ = ["RIPEMD"]
