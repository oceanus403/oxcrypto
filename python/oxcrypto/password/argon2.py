"""Argon2 password hashing and key derivation."""

from .._native import password as _password

ARGON2 = _password.ARGON2
Parameters = _password.Parameters

__all__ = ["ARGON2", "Parameters"]
