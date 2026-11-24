"""Tiger digest algorithms."""

from .._native import hash as _hash

TIGER = _hash.TIGER

__all__ = ["TIGER"]
