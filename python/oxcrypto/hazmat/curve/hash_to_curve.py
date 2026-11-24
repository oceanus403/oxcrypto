"""RFC 9380 hashing to elliptic curves."""

from ..._native import hazmat as _hazmat

HASH_TO_CURVE = _hazmat.HASH_TO_CURVE

__all__ = ["HASH_TO_CURVE"]
