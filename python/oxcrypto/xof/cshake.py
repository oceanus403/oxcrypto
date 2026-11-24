"""Customizable SHAKE extendable-output functions."""

from .._native import xof as _xof

CSHAKE = _xof.CSHAKE

__all__ = ["CSHAKE"]
