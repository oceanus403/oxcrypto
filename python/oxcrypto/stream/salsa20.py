"""Salsa20 stream ciphers."""

from .._native import stream as _stream

SALSA = _stream.SALSA
SalsaCipher = _stream.SalsaCipher

__all__ = ["SALSA", "SalsaCipher"]
