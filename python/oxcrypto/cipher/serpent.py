"""Serpent block cipher."""

from .._native import cipher as _cipher

SERPENT = _cipher.SERPENT

__all__ = ["SERPENT"]
