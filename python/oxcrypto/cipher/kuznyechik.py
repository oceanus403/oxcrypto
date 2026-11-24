"""Kuznyechik block cipher."""

from .._native import cipher as _cipher

KUZNYECHIK = _cipher.KUZNYECHIK

__all__ = ["KUZNYECHIK"]
