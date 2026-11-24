"""Cryptographic hash algorithms."""

from .._native import hash as _hash

Hasher = _hash.Hasher

__all__ = ["Hasher"]
