"""CAST5 block cipher (legacy)."""

from .._native import cipher as _cipher

CAST5 = _cipher.CAST5

__all__ = ["CAST5"]
