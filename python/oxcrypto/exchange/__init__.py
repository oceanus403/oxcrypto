"""Key exchange algorithms."""

from typing import Protocol

from oxcrypto import SecretBytes

__all__ = ["KeyExchangePrivateKey"]


class KeyExchangePrivateKey[PublicKey](Protocol):
    """Private key that agrees on a secret with a compatible public key."""

    def public_key(self) -> PublicKey: ...
    def exchange(self, peer: PublicKey, /) -> bytes: ...
    def exchange_secret(self, peer: PublicKey, /) -> SecretBytes: ...
