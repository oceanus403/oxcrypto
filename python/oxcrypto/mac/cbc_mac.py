"""CBC-MAC message authentication codes."""

from .._native import mac as _mac

CBC_MAC = _mac.CBC_MAC

__all__ = ["CBC_MAC"]
