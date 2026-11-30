"""Password-hashing functions."""

from typing import Protocol

__all__ = ["PasswordHasher", "PasswordVerifier"]


class PasswordVerifier(Protocol):
    """Verify a password against an encoded password record."""

    def verify(self, password: bytes, encoded: str, /) -> bool: ...


class PasswordHasher(PasswordVerifier, Protocol):
    """Create a password record with default options and verify it."""

    def hash(self, password: bytes, /) -> str: ...
