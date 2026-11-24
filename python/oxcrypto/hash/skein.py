"""Skein digest algorithms.

Variants are named `SKEIN<state bits>_<output bits>`, covering the Skein 1.3 output sizes for each state size.
"""

from .._native import hash as _hash

SKEIN = _hash.SKEIN

__all__ = ["SKEIN"]
