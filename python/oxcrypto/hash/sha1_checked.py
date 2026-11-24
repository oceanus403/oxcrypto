"""SHA-1 digest algorithms with collision detection.

SHA-1 is cryptographically broken. Available for legacy compatibility.
"""

from .._native import hash as _hash

SHA1_CHECKED = _hash.SHA1_CHECKED
CollisionResult = _hash.CollisionResult

__all__ = ["SHA1_CHECKED", "CollisionResult"]
