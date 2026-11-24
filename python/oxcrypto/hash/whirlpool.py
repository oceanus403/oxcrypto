"""Whirlpool digest algorithms."""

from .._native import hash as _hash

WHIRLPOOL = _hash.WHIRLPOOL

__all__ = ["WHIRLPOOL"]
