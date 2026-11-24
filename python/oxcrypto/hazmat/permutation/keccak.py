"""Keccak-f and Keccak-p permutations."""

from ..._native import hazmat as _hazmat

KECCAK = _hazmat.KECCAK

__all__ = ["KECCAK"]
