"""Magma and GOST 28147-89 block ciphers."""

from .._native import cipher as _cipher

MAGMA = _cipher.MAGMA

__all__ = ["MAGMA"]
