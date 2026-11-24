"""8-bit cipher feedback mode."""

from .._native import cipher as _cipher

CFB8 = _cipher.CFB8

__all__ = ["CFB8"]
