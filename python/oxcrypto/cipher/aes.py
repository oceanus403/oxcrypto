"""AES block cipher."""

from .._native import cipher as _cipher

AES = _cipher.AES

__all__ = ["AES"]
