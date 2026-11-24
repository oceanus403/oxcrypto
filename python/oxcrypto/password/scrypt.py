"""scrypt password hashing and key derivation."""

from .._native import password as _password

SCRYPT = _password.SCRYPT

__all__ = ["SCRYPT"]
