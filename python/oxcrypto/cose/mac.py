"""COSE_Mac0 (RFC 9052 §6) with RFC 9053 HMAC algorithms."""

from .._native import cose as _cose

COSE_MAC = _cose.COSE_MAC

__all__ = ["COSE_MAC"]
