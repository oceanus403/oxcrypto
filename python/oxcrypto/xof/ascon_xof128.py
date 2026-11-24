"""Ascon-XOF128 extendable-output function."""

from .._native import xof as _xof

ASCON_XOF128 = _xof.ASCON_XOF128

__all__ = ["ASCON_XOF128"]
