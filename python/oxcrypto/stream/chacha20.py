"""ChaCha stream ciphers."""

from .._native import stream as _stream

CHACHA = _stream.CHACHA
ChaChaCipher = _stream.ChaChaCipher

__all__ = ["CHACHA", "ChaChaCipher"]
