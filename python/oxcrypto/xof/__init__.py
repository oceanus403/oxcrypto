"""Extendable-output functions."""

from .._native import xof as _xof
from ._protocols import XOFAlgorithm

XOFHasher = _xof.XOFHasher
XOFReader = _xof.XOFReader

__all__ = ["XOFAlgorithm", "XOFHasher", "XOFReader"]
