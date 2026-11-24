"""SHA-3 digest algorithms."""

from .._native import hash as _hash

SHA3 = _hash.SHA3

__all__ = ["SHA3"]
