"""Cipher block chaining mode."""

from .._native import cipher as _cipher

CBC = _cipher.CBC

__all__ = ["CBC"]
