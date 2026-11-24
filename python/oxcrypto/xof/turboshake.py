"""TurboSHAKE extendable-output functions."""

from .._native import xof as _xof

TURBOSHAKE = _xof.TURBOSHAKE

__all__ = ["TURBOSHAKE"]
