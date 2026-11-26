"""Key derivation functions."""

from typing import ParamSpec, Protocol

__all__ = ["KeyDerivationFunction"]

_Options = ParamSpec("_Options")


class KeyDerivationFunction(Protocol[_Options]):
    """Derive key bytes from input key material and scheme options."""

    def derive(
        self, secret: bytes, /, *args: _Options.args, **kwargs: _Options.kwargs
    ) -> bytes: ...
