"""COSE_Encrypt0 (RFC 9052 §5) with RFC 9053 AEAD algorithms."""

from .._native import cose as _cose

COSE_ENC = _cose.COSE_ENC

__all__ = ["COSE_ENC"]
