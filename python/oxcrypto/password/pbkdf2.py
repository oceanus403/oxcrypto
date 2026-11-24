"""PBKDF2 with HMAC-SHA-256 or HMAC-SHA-512."""

from .._native import password as _password

PBKDF2 = _password.PBKDF2

__all__ = ["PBKDF2"]
