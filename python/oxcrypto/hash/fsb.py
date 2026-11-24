"""FSB digest algorithms."""

from .._native import hash as _hash

FSB = _hash.FSB

__all__ = ["FSB"]
