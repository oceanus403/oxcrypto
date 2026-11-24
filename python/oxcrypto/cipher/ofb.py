"""Output feedback mode."""

from .._native import cipher as _cipher

OFB = _cipher.OFB

__all__ = ["OFB"]
