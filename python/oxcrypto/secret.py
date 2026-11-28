"""Structural types for composing Rust-held key material."""

from typing import Protocol, TypeVar

from oxcrypto import SecretBytes

__all__ = ["SecretKeyFactory"]

_Key_co = TypeVar("_Key_co", covariant=True)


class SecretKeyFactory(Protocol[_Key_co]):
    """Create an algorithm-specific key object from opaque key material."""

    def from_secret(self, key: SecretBytes, /) -> _Key_co: ...
