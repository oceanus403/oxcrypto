"""Message authentication codes."""

from .._native import mac as _mac

MacKey = _mac.MacKey
MacState = _mac.MacState

__all__ = ["MacKey", "MacState"]
