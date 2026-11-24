"""AES key wrap (RFC 3394) and key wrap with padding (RFC 5649)."""

from .._native import keywrap as _keywrap

AES_KW = _keywrap.AES_KW

__all__ = ["AES_KW"]
