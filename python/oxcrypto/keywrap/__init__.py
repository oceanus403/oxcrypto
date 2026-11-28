"""Key wrapping algorithms."""

from typing import Protocol

from oxcrypto import SecretBytes

__all__ = ["KeyWrapAlgorithm"]


class KeyWrapAlgorithm[**Options](Protocol):
    """Wrap key material and recover it as bytes or an opaque secret."""

    def wrap(
        self,
        kek: bytes | SecretBytes,
        key: bytes | SecretBytes,
        /,
        *args: Options.args,
        **kwargs: Options.kwargs,
    ) -> bytes: ...

    def unwrap(
        self,
        kek: bytes | SecretBytes,
        wrapped: bytes,
        /,
        *args: Options.args,
        **kwargs: Options.kwargs,
    ) -> bytes: ...

    def unwrap_secret(
        self,
        kek: bytes | SecretBytes,
        wrapped: bytes,
        /,
        *args: Options.args,
        **kwargs: Options.kwargs,
    ) -> SecretBytes: ...
