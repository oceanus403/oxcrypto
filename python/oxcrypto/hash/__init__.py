"""Cryptographic hash algorithms."""

from .._native import hash as _hash
from ._protocols import HashAlgorithm, HashState

Hasher = _hash.Hasher

__all__ = ["HashAlgorithm", "HashState", "Hasher"]
