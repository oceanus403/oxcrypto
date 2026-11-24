"""RFC 6238 TOTP time-based one-time passwords."""

from .._native import otp as _otp

TOTP = _otp.TOTP

__all__ = ["TOTP"]
