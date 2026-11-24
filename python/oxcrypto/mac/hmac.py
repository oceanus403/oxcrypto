"""HMAC message authentication codes."""

from .._native import mac as _mac

HMAC = _mac.HMAC

__all__ = ["HMAC"]
