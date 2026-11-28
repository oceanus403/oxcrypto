"""Structural types for composing Rust-held key material."""

from typing import Protocol

from oxcrypto import SecretBytes

__all__ = ["SecretKeyFactory"]


class SecretKeyFactory[Key](Protocol):
    """Create an algorithm-specific key object from opaque key material."""

    def from_secret(self, key: SecretBytes, /) -> Key: ...
