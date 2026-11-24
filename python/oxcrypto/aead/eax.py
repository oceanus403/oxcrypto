"""EAX authenticated encryption."""

from .._native import aead as _aead

EAX = _aead.EAX
EaxKey = _aead.EaxKey

__all__ = ["EAX", "EaxKey"]
