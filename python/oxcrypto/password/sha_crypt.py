"""SHA-crypt for compatible Unix password records."""

from .._native import password as _password

SHA_CRYPT = _password.SHA_CRYPT

__all__ = ["SHA_CRYPT"]
