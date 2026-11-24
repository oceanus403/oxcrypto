"""XTEA block cipher (legacy)."""

from .._native import cipher as _cipher

XTEA = _cipher.XTEA

__all__ = ["XTEA"]
