# oxcrypto

Rust-based cryptographic infrastructure for Python, powered by RustCrypto.

Import a family module and select an algorithm by name. Fixed-output hashes
take bytes and return digest bytes. XOFs take an output length in bytes.
The password API provides password storage and key derivation.

```python
from oxcrypto.hash.sha2 import SHA2

algorithm = SHA2.SHA256
algorithm.digest(b"hello")
algorithm.digest_chunks([b"he", b"llo"])
```

The hash API supports SHA-2, SHA-3, Keccak, SHA-1, BLAKE3, BLAKE2, MD5, RIPEMD, collision-checked SHA-1, Whirlpool, MD4, SM3, MD2, Tiger, Grøstl, Shabal, Streebog, BelT, GOST R 34.11-94, Skein, JH, FSB, Kupyna, Ascon-Hash256, and Bash hash.

See [XOFs](docs/content/docs/xof/index.mdx) and
[password hashing](docs/content/docs/password/index.mdx) for the supported algorithms.

## Build and test

With uv, Python 3.10+, and Rust 1.88+:

```sh
uv run --locked --group test pytest -n 2 tests
uv build
```

## Lint and format checks

```sh
uv run --locked --only-group dev ruff check .
uv run --locked --only-group dev ruff format --check .
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

Run `bun install --frozen-lockfile` from the repository root to set up the Git
hooks. The hooks check staged source files and enforce Conventional Commits.

[Run the documentation site locally](docs/README.md).
