"""RFC 7468 PEM textual encoding."""

from .._native import encoding as _encoding

PEM = _encoding.PEM

__all__ = ["PEM"]
