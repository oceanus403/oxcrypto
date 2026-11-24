"""Extendable-output functions."""

from .._native import xof as _xof

XofHasher = _xof.XofHasher
XofReader = _xof.XofReader

__all__ = ["XofHasher", "XofReader"]
