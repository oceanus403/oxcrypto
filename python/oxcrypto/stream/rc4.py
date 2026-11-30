"""RC4 stream cipher (legacy)."""

from .._native import stream as _stream

RC4 = _stream.RC4
RC4Cipher = _stream.RC4Cipher
RC4Key = _stream.RC4Key

__all__ = ["RC4", "RC4Cipher", "RC4Key"]
