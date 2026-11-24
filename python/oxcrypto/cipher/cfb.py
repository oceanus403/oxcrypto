"""Full-block cipher feedback mode."""

from .._native import cipher as _cipher

CFB = _cipher.CFB

__all__ = ["CFB"]
