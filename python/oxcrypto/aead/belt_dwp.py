"""belt-dwp authenticated encryption."""

from .._native import aead as _aead

BELT_DWP = _aead.BELT_DWP
BeltDwpKey = _aead.BeltDwpKey

__all__ = ["BELT_DWP", "BeltDwpKey"]
