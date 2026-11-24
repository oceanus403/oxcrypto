"""IDEA block cipher (legacy)."""

from .._native import cipher as _cipher

IDEA = _cipher.IDEA

__all__ = ["IDEA"]
