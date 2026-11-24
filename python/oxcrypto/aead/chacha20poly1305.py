"""ChaCha20-Poly1305 authenticated encryption."""

from .._native import aead as _aead

CHACHA20_POLY1305 = _aead.CHACHA20_POLY1305
ChaCha20Poly1305Key = _aead.ChaCha20Poly1305Key

__all__ = ["CHACHA20_POLY1305", "ChaCha20Poly1305Key"]
