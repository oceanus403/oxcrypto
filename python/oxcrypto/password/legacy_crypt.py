"""Verify-only legacy Unix crypt records. These formats are insecure."""

from .._native import password as _password

LEGACY_CRYPT = _password.LEGACY_CRYPT

__all__ = ["LEGACY_CRYPT"]
