"""Key encapsulation mechanisms."""

from typing import Protocol

__all__ = ["DecapsulationKey", "EncapsulationKey"]


class EncapsulationKey(Protocol):
    """Public key that produces a ciphertext and a shared secret."""

    def encapsulate(self) -> tuple[bytes, bytes]: ...


class DecapsulationKey(Protocol):
    """Private key that recovers a shared secret from a ciphertext."""

    def public_key(self) -> EncapsulationKey: ...
    def decapsulate(self, ciphertext: bytes, /) -> bytes: ...
