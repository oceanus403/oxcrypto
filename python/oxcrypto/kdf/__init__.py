"""Key derivation functions."""

from typing import Protocol

from oxcrypto import SecretBytes

__all__ = ["KeyDerivationFunction"]


class KeyDerivationFunction[**Options](Protocol):
    """Derive key material using the supplied scheme options."""

    def derive(
        self, secret: bytes, /, *args: Options.args, **kwargs: Options.kwargs
    ) -> bytes: ...

    def derive_secret(
        self, secret: SecretBytes, /, *args: Options.args, **kwargs: Options.kwargs
    ) -> SecretBytes: ...
