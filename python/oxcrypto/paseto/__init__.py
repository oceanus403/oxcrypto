"""PASETO v3 and v4 tokens (local and public purposes)."""

from .._native import paseto as _paseto

PASETO = _paseto.PASETO
unverified_footer = _paseto.unverified_footer

__all__ = ["PASETO", "unverified_footer"]
