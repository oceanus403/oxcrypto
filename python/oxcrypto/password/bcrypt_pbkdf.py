"""OpenBSD bcrypt password-based key derivation."""

from .._native import password as _password

BCRYPT_PBKDF = _password.BCRYPT_PBKDF

__all__ = ["BCRYPT_PBKDF"]
