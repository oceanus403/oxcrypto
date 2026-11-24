"""Speck block ciphers."""

from .._native import cipher as _cipher

SPECK = _cipher.SPECK

__all__ = ["SPECK"]
