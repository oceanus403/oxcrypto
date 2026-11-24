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

See [XOFs](docs/content/docs/xof/index.mdx),
[password hashing](docs/content/docs/password/index.mdx), and
[random generation](docs/content/docs/random/index.mdx) for the supported algorithms.

## Build and test

With uv, Python 3.10+, and Rust 1.88+:

```sh
uv run --locked --group test pytest -n 2 tests
uv build
uv run --no-project scripts/licenses.py finalize dist
```

`finalize` sets each wheel's `License-Expression` to cover the Rust crates it
links and marks that field as `Dynamic` in the sdist (PEP 639, PEP 643).

## Lint and format checks

```sh
uv run --locked --only-group dev ruff check .
uv run --locked --only-group dev ruff format --check .
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

Run `bun install --frozen-lockfile` from the repository root to set up the Git
hooks. The hooks check staged source files and enforce Conventional Commits.

[Run the documentation site locally](docs/README.md). See
[CONTRIBUTING.md](CONTRIBUTING.md) for API contracts and conventions.

## License

oxcrypto is licensed under either of [Apache License, Version 2.0](LICENSE-APACHE)
or [MIT license](LICENSE-MIT), at your option.

Wheels also contain the third-party Rust crates listed in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). Regenerate it after
dependency changes:

```sh
cargo about generate --locked --fail about.hbs -o THIRD_PARTY_LICENSES.md
cargo deny --locked check
```

