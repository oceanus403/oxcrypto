"""Ascon-AEAD128 authenticated encryption (NIST SP 800-232)."""

from .._native import aead as _aead

ASCON_AEAD128 = _aead.ASCON_AEAD128
AsconAead128Key = _aead.AsconAead128Key

__all__ = ["ASCON_AEAD128", "AsconAead128Key"]
