"""RC6 block cipher."""

from .._native import cipher as _cipher

RC6 = _cipher.RC6

__all__ = ["RC6"]
