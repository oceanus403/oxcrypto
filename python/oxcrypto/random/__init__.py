"""Random byte generation."""

from .._native import random as _random

bytes = _random.bytes

__all__ = ["bytes"]
