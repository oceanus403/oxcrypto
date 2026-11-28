"""Authenticated encryption with associated data."""

from typing import Protocol

__all__ = ["AEADKey"]


class AEADKey[**Inputs](Protocol):
    """Key bound to an authenticated encryption algorithm."""

    def encrypt(self, /, *args: Inputs.args, **kwargs: Inputs.kwargs) -> bytes: ...

    def decrypt(self, /, *args: Inputs.args, **kwargs: Inputs.kwargs) -> bytes: ...
