"""Deoxys authenticated encryption."""

from .._native import aead as _aead

DEOXYS = _aead.DEOXYS
DeoxysKey = _aead.DeoxysKey

__all__ = ["DEOXYS", "DeoxysKey"]
