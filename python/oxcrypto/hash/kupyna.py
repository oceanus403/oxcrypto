"""Kupyna digest algorithms.

`KUPYNA` takes a keyword-only `digest_size` of 1–64 bytes: up to 32 bytes uses the 512-bit state, above it the 1024-bit state, as in DSTU 7564:2014, which defines outputs in multiples of 8 bits.
"""

from .._native import hash as _hash

KUPYNA = _hash.KUPYNA

__all__ = ["KUPYNA"]
