"""Pre-standard Keccak digest algorithms."""

from .._native import hash as _hash

KECCAK = _hash.KECCAK

__all__ = ["KECCAK"]
