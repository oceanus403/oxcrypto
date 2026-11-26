"""Salsa20 stream ciphers."""

from .._native import stream as _stream

SALSA = _stream.SALSA
SalsaCipher = _stream.SalsaCipher
SalsaKey = _stream.SalsaKey

__all__ = ["SALSA", "SalsaCipher", "SalsaKey"]
