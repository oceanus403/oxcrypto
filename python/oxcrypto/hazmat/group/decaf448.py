"""The decaf448 prime-order group (RFC 9496)."""

from ..._native import hazmat as _hazmat

DECAF448 = _hazmat.DECAF448

__all__ = ["DECAF448"]
