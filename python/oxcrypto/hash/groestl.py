"""Grøstl digest algorithms."""

from .._native import hash as _hash

GROESTL = _hash.GROESTL

__all__ = ["GROESTL"]
