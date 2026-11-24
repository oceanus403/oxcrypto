"""Skein digest algorithms."""

from .._native import hash as _hash

SKEIN = _hash.SKEIN

__all__ = ["SKEIN"]
