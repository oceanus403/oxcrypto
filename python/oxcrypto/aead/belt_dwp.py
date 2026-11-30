"""belt-dwp authenticated encryption."""

from .._native import aead as _aead

BELT_DWP = _aead.BELT_DWP
BeltDWPKey = _aead.BeltDWPKey

__all__ = ["BELT_DWP", "BeltDWPKey"]
