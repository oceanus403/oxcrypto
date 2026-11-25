"""Authenticated encryption with associated data."""

from typing import Protocol

__all__ = ["AEADKey"]


class AEADKey(Protocol):
    """Key bound to an authenticated encryption algorithm."""

    def encrypt(
        self, nonce: bytes, data: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...

    def decrypt(
        self, nonce: bytes, data: bytes, /, *, associated_data: bytes = b""
    ) -> bytes: ...
