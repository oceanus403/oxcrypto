"""AEGIS authenticated encryption (experimental)."""

from .._native import aead as _aead

AEGIS = _aead.AEGIS
AegisKey = _aead.AegisKey

__all__ = ["AEGIS", "AegisKey"]
