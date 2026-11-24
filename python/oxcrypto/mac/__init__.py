"""Message authentication codes."""

from .._native import mac as _mac

MacState = _mac.MacState

__all__ = ["MacState"]
