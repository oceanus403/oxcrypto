"""CMAC message authentication codes."""

from .._native import mac as _mac

CMAC = _mac.CMAC

__all__ = ["CMAC"]
