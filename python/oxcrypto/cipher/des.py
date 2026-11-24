"""DES and Triple DES block ciphers (legacy)."""

from .._native import cipher as _cipher

DES = _cipher.DES

__all__ = ["DES"]
