"""belt-mac message authentication code."""

from .._native import mac as _mac

BELT_MAC = _mac.BELT_MAC

__all__ = ["BELT_MAC"]
