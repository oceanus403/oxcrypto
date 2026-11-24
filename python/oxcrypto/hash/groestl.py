"""Grøstl digest algorithms.

`GROESTL` takes a keyword-only `digest_size` of 1–64 bytes: up to 32 bytes uses the Grøstl-256 permutation, above it Grøstl-512, as in the specification. Only 224, 256, 384 and 512 bits were submitted to the SHA-3 competition.
"""

from .._native import hash as _hash

GROESTL = _hash.GROESTL

__all__ = ["GROESTL"]
