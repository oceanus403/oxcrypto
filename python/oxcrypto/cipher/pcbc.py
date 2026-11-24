"""Propagating cipher block chaining mode."""

from .._native import cipher as _cipher

PCBC = _cipher.PCBC

__all__ = ["PCBC"]
