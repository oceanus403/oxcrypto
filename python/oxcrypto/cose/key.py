"""COSE_Key (RFC 9052 §7, RFC 9053 §7)."""

from .._native import cose as _cose

COSE_KEY = _cose.COSE_KEY

__all__ = ["COSE_KEY"]
