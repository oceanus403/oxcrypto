"""Key wrapping algorithms."""

from typing import ParamSpec, Protocol

from oxcrypto import SecretBytes

__all__ = ["KeyWrapAlgorithm"]

_Options = ParamSpec("_Options")


class KeyWrapAlgorithm(Protocol[_Options]):
    """Wrap key material and recover it as bytes or an opaque secret."""

    def wrap(
        self,
        kek: bytes | SecretBytes,
        key: bytes | SecretBytes,
        /,
        *args: _Options.args,
        **kwargs: _Options.kwargs,
    ) -> bytes: ...

    def unwrap(
        self,
        kek: bytes | SecretBytes,
        wrapped: bytes,
        /,
        *args: _Options.args,
        **kwargs: _Options.kwargs,
    ) -> bytes: ...

    def unwrap_secret(
        self,
        kek: bytes | SecretBytes,
        wrapped: bytes,
        /,
        *args: _Options.args,
        **kwargs: _Options.kwargs,
    ) -> SecretBytes: ...
