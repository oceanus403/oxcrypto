"""MD5 digest algorithms.

MD5 is cryptographically broken. Available for legacy compatibility.
"""

from .._native import hash as _hash

MD5 = _hash.MD5

__all__ = ["MD5"]
