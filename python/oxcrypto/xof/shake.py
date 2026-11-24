"""SHAKE extendable-output algorithms."""

from .._native import xof as _xof

SHAKE = _xof.SHAKE

__all__ = ["SHAKE"]
