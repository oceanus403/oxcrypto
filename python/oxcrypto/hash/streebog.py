"""Streebog digest algorithms."""

from .._native import hash as _hash

STREEBOG = _hash.STREEBOG

__all__ = ["STREEBOG"]
