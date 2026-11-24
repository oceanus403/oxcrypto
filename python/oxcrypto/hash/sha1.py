"""SHA-1 digest algorithms.

SHA-1 is cryptographically broken. Available for legacy compatibility.
"""

from .._native import hash as _hash

SHA1 = _hash.SHA1

__all__ = ["SHA1"]
