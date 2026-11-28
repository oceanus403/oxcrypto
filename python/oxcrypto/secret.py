"""Structural types for composing Rust-held key material."""

from typing import Protocol

from oxcrypto import SecretBytes
from oxcrypto.kdf import KeyDerivationFunction

__all__ = ["SecretKeyFactory", "derive_key"]


class SecretKeyFactory[Key](Protocol):
    """Create an algorithm-specific key object from opaque key material."""

    def from_secret(self, key: SecretBytes, /) -> Key: ...


def derive_key[Key, **Options](
    factory: SecretKeyFactory[Key],
    kdf: KeyDerivationFunction[Options],
    secret: SecretBytes,
    /,
    *args: Options.args,
    **kwargs: Options.kwargs,
) -> Key:
    """Derive and import a key while keeping its bytes in Rust."""
    return factory.from_secret(kdf.derive_secret(secret, *args, **kwargs))
