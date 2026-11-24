"""Multi-algorithm password verification from the password-auth crate."""

from .._native import password as _password

PASSWORD_AUTH = _password.PASSWORD_AUTH

__all__ = ["PASSWORD_AUTH"]
