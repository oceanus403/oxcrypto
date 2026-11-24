"""KangarooTwelve extendable-output functions."""

from .._native import xof as _xof

K12 = _xof.K12

__all__ = ["K12"]
