"""Encode, verify and slice BLAKE3 content with the experimental Bao format.

> [!WARNING]
> Experimental: Bao is defined by the [Bao specification](https://github.com/oconnor663/bao/blob/master/docs/spec.md), not by a standards body. oxcrypto wraps the [`bao`](https://crates.io/crates/bao) crate 0.13.1, which its author describes as beta software that has not been formally audited (no published audit). It declares no `rust-version`; oxcrypto builds it with Rust 1.88.

`encode` and `outboard` return the encoding and the 32-byte root hash, which equals the BLAKE3 digest of the content. `decode`, `decode_outboard` and `decode_slice` check the input against the root hash and raise `ValueError` for a hash mismatch or truncated input; they never return partly checked content. `extract_slice` and `extract_slice_outboard` copy the parts of an encoding needed for a content range without checking them; the receiver checks the slice with `decode_slice` and the same `start` and `length`. Bytes after the end of a combined encoding or slice are ignored; `decode_outboard` raises `ValueError` when `data` is longer than the content the outboard tree covers. Bao takes no key, so it holds no secret state.

`new` returns a `BaoEncoder` that takes the content in chunks: `update(data)` adds a chunk, `finalize()` returns the same result as `encode` (or `outboard` with `outboard=True`), `copy()` forks the state and `reset()` starts over. The encoding is kept in memory until `finalize`.

> [!IMPORTANT]
> `finalize` can be called once. After it, `update` and `finalize` raise `ValueError` until `reset`. Encoders can be shared between threads but are not meant for concurrent use.

- Encoding into and decoding from Python file objects, chunk-by-chunk decoding and seeking within an encoding are deferred: the `bao` decoders read from a Rust `std::io::Read` source, which needs a Python file adapter.
"""

from .._native import hash as _hash

BAO = _hash.BAO
BaoEncoder = _hash.BaoEncoder

__all__ = ["BAO", "BaoEncoder"]
