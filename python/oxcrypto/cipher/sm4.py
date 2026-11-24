"""SM4 block cipher."""

from .._native import cipher as _cipher

SM4 = _cipher.SM4

__all__ = ["SM4"]
