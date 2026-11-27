from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from oxcrypto import SecretBytes

if TYPE_CHECKING:
    from . import MacKey
else:
    from .._native import mac as _mac

    MacKey = _mac.MacKey


class MacAlgorithm(Protocol):
    """Message authentication algorithm that creates a MAC key."""

    def generate(self) -> MacKey: ...
    def from_bytes(self, key: bytes, /) -> MacKey: ...
    def from_secret(self, key: SecretBytes, /) -> MacKey: ...
