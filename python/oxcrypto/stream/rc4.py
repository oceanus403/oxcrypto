"""RC4 stream cipher (legacy)."""

from .._native import stream as _stream

RC4 = _stream.RC4
Rc4Cipher = _stream.Rc4Cipher
Rc4Key = _stream.Rc4Key

__all__ = ["RC4", "Rc4Cipher", "Rc4Key"]
