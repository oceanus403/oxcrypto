"""BLAKE3 digest algorithms.

Keyword-only options: `digest_size` (any positive length; BLAKE3 is extendable, so shorter outputs are prefixes of longer ones), `key` (32 bytes, keyed hashing) or `derive_key_context` (a hardcoded, globally unique context string for key derivation). `key` and `derive_key_context` are mutually exclusive.
"""

from .._native import hash as _hash

BLAKE3 = _hash.BLAKE3

__all__ = ["BLAKE3"]
