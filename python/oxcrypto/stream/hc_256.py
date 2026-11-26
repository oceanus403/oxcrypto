"""HC-256 stream cipher."""

from .._native import stream as _stream

HC256 = _stream.HC256
Hc256Cipher = _stream.Hc256Cipher
Hc256Key = _stream.Hc256Key

__all__ = ["HC256", "Hc256Cipher", "Hc256Key"]
