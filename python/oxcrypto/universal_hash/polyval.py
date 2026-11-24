"""POLYVAL universal hash."""

from .._native import universal_hash as _universal_hash

POLYVAL = _universal_hash.POLYVAL

__all__ = ["POLYVAL"]
