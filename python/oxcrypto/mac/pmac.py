"""PMAC message authentication codes."""

from .._native import mac as _mac

PMAC = _mac.PMAC

__all__ = ["PMAC"]
