"""Ascon-Hash256 digest algorithms."""

from .._native import hash as _hash

ASCON_HASH256 = _hash.ASCON_HASH256

__all__ = ["ASCON_HASH256"]
