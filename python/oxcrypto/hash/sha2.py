"""SHA-2 digest algorithms."""

from .._native import hash as _hash

SHA2 = _hash.SHA2

__all__ = ["SHA2"]
