"""JH digest algorithms."""

from .._native import hash as _hash

JH = _hash.JH

__all__ = ["JH"]
