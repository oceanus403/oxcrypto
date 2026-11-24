"""Blowfish block cipher (legacy)."""

from .._native import cipher as _cipher

BLOWFISH = _cipher.BLOWFISH

__all__ = ["BLOWFISH"]
