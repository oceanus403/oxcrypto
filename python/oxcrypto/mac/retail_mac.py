"""Retail MAC (ISO/IEC 9797-1 MAC algorithm 3) message authentication codes."""

from .._native import mac as _mac

RETAIL_MAC = _mac.RETAIL_MAC

__all__ = ["RETAIL_MAC"]
