"""COSE_Sign1 and COSE_Sign (RFC 9052 §4) with RFC 9053 signature algorithms."""

from .._native import cose as _cose

COSE_SIGN = _cose.COSE_SIGN
sign = _cose.sign

__all__ = ["COSE_SIGN", "sign"]
