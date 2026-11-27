"""Authenticated encryption with associated data."""

from typing import ParamSpec, Protocol

__all__ = ["AEADKey"]


_Inputs = ParamSpec("_Inputs")


class AEADKey(Protocol[_Inputs]):
    """Key bound to an authenticated encryption algorithm."""

    def encrypt(self, /, *args: _Inputs.args, **kwargs: _Inputs.kwargs) -> bytes: ...

    def decrypt(self, /, *args: _Inputs.args, **kwargs: _Inputs.kwargs) -> bytes: ...
