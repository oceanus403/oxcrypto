"""bcrypt for OpenBSD-compatible password records."""

from .._native import password as _password

BCRYPT = _password.BCRYPT

__all__ = ["BCRYPT"]
