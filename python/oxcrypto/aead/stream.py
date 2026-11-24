"""STREAM online authenticated encryption (aead-stream)."""

from .._native import aead as _aead

StreamEncryptor = _aead.StreamEncryptor
StreamDecryptor = _aead.StreamDecryptor

__all__ = ["StreamDecryptor", "StreamEncryptor"]
