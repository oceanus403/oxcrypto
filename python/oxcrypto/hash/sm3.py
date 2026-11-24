"""SM3 digest algorithms."""

from .._native import hash as _hash

SM3 = _hash.SM3

__all__ = ["SM3"]
