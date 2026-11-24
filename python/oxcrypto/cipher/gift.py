"""GIFT-128 block cipher."""

from .._native import cipher as _cipher

GIFT = _cipher.GIFT

__all__ = ["GIFT"]
