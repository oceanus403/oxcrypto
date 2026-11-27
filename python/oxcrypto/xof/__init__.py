"""Extendable-output functions."""

from .._native import xof as _xof
from ._protocols import XofAlgorithm

XofHasher = _xof.XofHasher
XofReader = _xof.XofReader

__all__ = ["XofAlgorithm", "XofHasher", "XofReader"]
