"""Key encapsulation mechanisms."""

from typing import Protocol

from oxcrypto import SecretBytes

__all__ = ["DecapsulationKey", "EncapsulationKey"]


class EncapsulationKey(Protocol):
    """Public key that produces a ciphertext and a shared secret."""

    def encapsulate(self) -> tuple[bytes, bytes]: ...
    def encapsulate_secret(self) -> tuple[bytes, SecretBytes]: ...


class DecapsulationKey(Protocol):
    """Private key that recovers a shared secret from a ciphertext."""

    def public_key(self) -> EncapsulationKey: ...
    def decapsulate(self, ciphertext: bytes, /) -> bytes: ...
    def decapsulate_secret(self, ciphertext: bytes, /) -> SecretBytes: ...
