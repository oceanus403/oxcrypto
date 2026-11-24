"""MD4 digest algorithms.

MD4 is cryptographically broken. Available for legacy compatibility.
"""

from .._native import hash as _hash

MD4 = _hash.MD4

__all__ = ["MD4"]
