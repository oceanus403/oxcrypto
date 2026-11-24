"""NIST SP 800-185 TupleHash and TupleHashXOF."""

from .._native import xof as _xof

TUPLE_HASH = _xof.TUPLE_HASH

__all__ = ["TUPLE_HASH"]
