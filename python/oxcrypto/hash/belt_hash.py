"""BelT digest algorithms."""

from .._native import hash as _hash

BELT_HASH = _hash.BELT_HASH

__all__ = ["BELT_HASH"]
