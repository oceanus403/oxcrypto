"""Key derivation functions."""

from typing import ParamSpec, Protocol

from oxcrypto import SecretBytes

__all__ = ["KeyDerivationFunction"]

_Options = ParamSpec("_Options")


class KeyDerivationFunction(Protocol[_Options]):
    """Derive key material using the supplied scheme options."""

    def derive(
        self, secret: bytes, /, *args: _Options.args, **kwargs: _Options.kwargs
    ) -> bytes: ...

    def derive_secret(
        self, secret: SecretBytes, /, *args: _Options.args, **kwargs: _Options.kwargs
    ) -> SecretBytes: ...
