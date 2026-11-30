"""HC-256 stream cipher."""

from .._native import stream as _stream

HC256 = _stream.HC256
HC256Cipher = _stream.HC256Cipher
HC256Key = _stream.HC256Key

__all__ = ["HC256", "HC256Cipher", "HC256Key"]
