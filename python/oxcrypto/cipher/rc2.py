"""RC2 block cipher (legacy)."""

from .._native import cipher as _cipher

RC2 = _cipher.RC2

__all__ = ["RC2"]
