"""Message authentication codes."""

from .._native import mac as _mac
from ._protocols import MACAlgorithm

MACKey = _mac.MACKey
MACState = _mac.MACState

__all__ = ["MACAlgorithm", "MACKey", "MACState"]
