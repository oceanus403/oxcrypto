"""Bash hash digest algorithms."""

from .._native import hash as _hash

BASH_HASH = _hash.BASH_HASH

__all__ = ["BASH_HASH"]
