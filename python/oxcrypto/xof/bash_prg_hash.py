"""Bash programmable hash."""

from .._native import xof as _xof

BASH_PRG_HASH = _xof.BASH_PRG_HASH

__all__ = ["BASH_PRG_HASH"]
