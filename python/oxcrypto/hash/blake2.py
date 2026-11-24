"""BLAKE2 digest algorithms.

`BLAKE2B` and `BLAKE2S` take a keyword-only `digest_size` of 1–64 and 1–32 bytes (default: the maximum). All sequential variants accept `key` (up to 64/32 bytes; RFC 7693 keyed mode, a MAC), `salt` and `person` (up to 16/8 bytes).

`BLAKE2BP` and `BLAKE2SP` are the 4-way and 8-way parallel variants from `blake2b_simd`/`blake2s_simd`. They accept only `digest_size`: keyed, salted and personalized use is blocked (upstream: oconnor663/blake2_simd, patch prepared), because those crates do not zeroize their state.
"""

from .._native import hash as _hash

BLAKE2 = _hash.BLAKE2

__all__ = ["BLAKE2"]
