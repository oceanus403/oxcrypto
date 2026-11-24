"""Infinite garble extension mode."""

from .._native import cipher as _cipher

IGE = _cipher.IGE

__all__ = ["IGE"]
