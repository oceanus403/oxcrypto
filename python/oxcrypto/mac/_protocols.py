from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from oxcrypto import SecretBytes

if TYPE_CHECKING:
    from . import MACKey
else:
    from .._native import mac as _mac

    MACKey = _mac.MACKey


class MACAlgorithm(Protocol):
    """Message authentication algorithm that creates a MAC key."""

    def generate(self) -> MACKey: ...
    def from_bytes(self, key: bytes, /) -> MACKey: ...
    def from_secret(self, key: SecretBytes, /) -> MACKey: ...
