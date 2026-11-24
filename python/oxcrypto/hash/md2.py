"""MD2 digest algorithms.

MD2 is cryptographically broken. Available for legacy compatibility.
"""

from .._native import hash as _hash

MD2 = _hash.MD2

__all__ = ["MD2"]
