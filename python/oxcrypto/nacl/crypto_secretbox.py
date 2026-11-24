"""crypto_secretbox secret-key authenticated encryption."""

from .._native import nacl as _nacl

CRYPTO_SECRETBOX = _nacl.CRYPTO_SECRETBOX

__all__ = ["CRYPTO_SECRETBOX"]
