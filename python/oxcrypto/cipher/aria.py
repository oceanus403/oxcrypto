"""ARIA block cipher."""

from .._native import cipher as _cipher

ARIA = _cipher.ARIA

__all__ = ["ARIA"]
