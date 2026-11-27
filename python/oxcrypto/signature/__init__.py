"""Digital signatures."""

from typing import ParamSpec, Protocol

__all__ = ["SigningKey", "VerifyingKey"]

_Options = ParamSpec("_Options")


class SigningKey(Protocol[_Options]):
    """Private key that signs bytes using the supplied scheme options."""

    def sign(
        self, message: bytes, /, *args: _Options.args, **kwargs: _Options.kwargs
    ) -> bytes: ...


class VerifyingKey(Protocol[_Options]):
    """Public key that checks a signature using the supplied scheme options."""

    def verify(
        self,
        signature: bytes,
        message: bytes,
        /,
        *args: _Options.args,
        **kwargs: _Options.kwargs,
    ) -> bool: ...
