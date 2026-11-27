"""Message authentication codes."""

from .._native import mac as _mac
from ._protocols import MacAlgorithm

MacKey = _mac.MacKey
MacState = _mac.MacState

__all__ = ["MacAlgorithm", "MacKey", "MacState"]
