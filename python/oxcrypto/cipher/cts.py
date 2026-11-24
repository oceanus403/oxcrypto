"""Ciphertext stealing modes."""

from .._native import cipher as _cipher

CTS = _cipher.CTS

__all__ = ["CTS"]
