"""The ristretto255 prime-order group (RFC 9496)."""

from ..._native import hazmat as _hazmat

RISTRETTO255 = _hazmat.RISTRETTO255

__all__ = ["RISTRETTO255"]
