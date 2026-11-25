"""Key exchange algorithms."""

from typing import Protocol, TypeVar

from oxcrypto import SecretBytes

__all__ = ["KeyExchangePrivateKey"]

_PublicKey = TypeVar("_PublicKey")


class KeyExchangePrivateKey(Protocol[_PublicKey]):
    """Private key that agrees on a secret with a compatible public key."""

    def public_key(self) -> _PublicKey: ...
    def exchange(self, peer: _PublicKey, /) -> bytes: ...
    def exchange_secret(self, peer: _PublicKey, /) -> SecretBytes: ...
