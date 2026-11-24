"""yescrypt password hashing and key derivation."""

from .._native import password as _password

YESCRYPT = _password.YESCRYPT

__all__ = ["YESCRYPT"]
