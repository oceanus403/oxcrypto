"""Ascon-XOF128 and Ascon-CXOF128 extendable-output functions."""

from .._native import xof as _xof

ASCON_CXOF128 = _xof.ASCON_CXOF128
ASCON_XOF128 = _xof.ASCON_XOF128

__all__ = ["ASCON_CXOF128", "ASCON_XOF128"]
