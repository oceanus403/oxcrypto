"""Xoodyak authenticated encryption (experimental)."""

from .._native import aead as _aead

XOODYAK = _aead.XOODYAK
XoodyakKey = _aead.XoodyakKey

__all__ = ["XOODYAK", "XoodyakKey"]
