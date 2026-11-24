"""RC5 block cipher."""

from .._native import cipher as _cipher

RC5 = _cipher.RC5

__all__ = ["RC5"]
