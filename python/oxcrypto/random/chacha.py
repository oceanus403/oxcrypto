"""ChaCha deterministic random generators."""

from .._native import random as _random

CHACHA = _random.CHACHA
ChaChaRng = _random.ChaChaRng

__all__ = ["CHACHA", "ChaChaRng"]
