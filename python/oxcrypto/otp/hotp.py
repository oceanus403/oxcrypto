"""RFC 4226 HOTP counter-based one-time passwords."""

from .._native import otp as _otp

HOTP = _otp.HOTP

__all__ = ["HOTP"]
