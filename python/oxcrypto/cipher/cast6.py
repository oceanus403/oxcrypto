"""CAST6 block cipher."""

from .._native import cipher as _cipher

CAST6 = _cipher.CAST6

__all__ = ["CAST6"]
