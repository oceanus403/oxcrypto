"""ChaCha deterministic random generators."""

from .._native import random as _random

CHACHA = _random.CHACHA
ChaChaRNG = _random.ChaChaRNG

__all__ = ["CHACHA", "ChaChaRNG"]
