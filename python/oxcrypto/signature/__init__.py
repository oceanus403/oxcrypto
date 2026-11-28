"""Digital signatures."""

from typing import Protocol

__all__ = ["SigningKey", "VerifyingKey"]


class SigningKey[**Options](Protocol):
    """Private key that signs bytes using the supplied scheme options."""

    def sign(
        self, message: bytes, /, *args: Options.args, **kwargs: Options.kwargs
    ) -> bytes: ...


class VerifyingKey[**Options](Protocol):
    """Public key that checks a signature using the supplied scheme options."""

    def verify(
        self,
        signature: bytes,
        message: bytes,
        /,
        *args: Options.args,
        **kwargs: Options.kwargs,
    ) -> bool: ...
