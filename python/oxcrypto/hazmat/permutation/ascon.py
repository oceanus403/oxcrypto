"""Ascon permutation."""

from ..._native import hazmat as _hazmat

ASCON = _hazmat.ASCON

__all__ = ["ASCON"]
