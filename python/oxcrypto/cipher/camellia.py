"""Camellia block cipher."""

from .._native import cipher as _cipher

CAMELLIA = _cipher.CAMELLIA

__all__ = ["CAMELLIA"]
