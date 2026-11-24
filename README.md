# oxcrypto

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](Cargo.toml)
[![Status: pre-release](https://img.shields.io/badge/status-pre--release-lightgrey)](#project-status)

Rust-native cryptographic infrastructure for Python.

oxcrypto does not implement cryptography itself. It brings established Rust
implementations, with [RustCrypto](https://github.com/RustCrypto) as the
baseline, together under one strongly typed Python API.

[Documentation](docs/content/docs/index.mdx) ·
[Capabilities](#capabilities) ·
[Installation](#installation) ·
[Usage](#usage) ·
[Project status](#project-status) ·
[Contributing](CONTRIBUTING.md)

## Why oxcrypto

- **One API across families.** Every algorithm is selected from a frozen enum,
  such as `SHA2.SHA256` or `ARGON2.ARGON2ID`. Data arguments are positional
  bytes, options are keyword-only, and invalid parameters raise `ValueError`.
  The same conventions apply to hashes, XOFs, ciphers and password hashes.
- **Breadth from one package.** Hashes, XOFs, stream ciphers, password
  hashing, key derivation, random generation, encodings and permutations ship
  in one native extension, and more families are in progress.
- **No in-house cryptography.** Every algorithm wraps a published Rust crate,
  mostly from RustCrypto. Its docs page names the crate, its exact version,
  its maturity and the standard it implements.
- **Labels on every algorithm.** Algorithms are marked legacy, experimental
  or hazmat where that applies. Algorithms that are not available yet are
  listed as blocked or deferred, with the reason.
- **Published test vectors.** Tests use vectors from the standards,
  reference implementations or upstream crates, stored as JSON under
  `tests/data`.
- **License metadata per distribution.** Each wheel's SPDX
  `License-Expression` lists the licenses of the crates compiled into it, and
  the wheel ships their notices.

## Capabilities

| Family | Algorithms |
|---|---|
| [Hashes](docs/content/docs/hashes/index.mdx) | SHA-2, SHA-3, Keccak, BLAKE2 (variable length, keyed, salt, personalization; BLAKE2bp/BLAKE2sp), BLAKE3 (keyed, key derivation, extendable output), SM3, Streebog, BelT, Bash, Ascon-Hash256, Kupyna, Grøstl, Skein, JH, Shabal, Whirlpool, Tiger, FSB, RIPEMD; legacy: SHA-1, collision-checked SHA-1, MD5, MD4, MD2, GOST R 34.11-94; incremental `new()` hashers for every hash |
| [Extendable-output functions](docs/content/docs/xof/index.mdx) | SHAKE, cSHAKE, TurboSHAKE, KangarooTwelve, Ascon-XOF128, Bash programmable hash |
| [Stream ciphers](docs/content/docs/stream/index.mdx) | ChaCha8/12/20, XChaCha8/12/20, ChaCha20 (original), Salsa20/8, /12, /20, XSalsa8/12/20, HC-256, Rabbit; legacy: RC4 |
| [Password hashing](docs/content/docs/password/index.mdx) | Argon2d/i/id, scrypt, yescrypt, Balloon, PBKDF2, SHA-crypt, bcrypt-pbkdf |
| [Key derivation](docs/content/docs/kdf/index.mdx) | HKDF, KBKDF (counter, feedback, double-pipeline), ANSI X9.63 KDF, NIST SP 800-56C one-step KDF, bake-kdf, belt-keyrep |
| [Random generation](docs/content/docs/random/index.mdx) | Operating system CSPRNG, seeded ChaCha8/12/20 generators |
| [Encodings](docs/content/docs/encoding/index.mdx) | Base16, Base32 and Base64 (`base16ct`, `base32ct`, `base64ct`), RFC 7468 PEM |
| [Signatures](docs/content/docs/signature/index.mdx) | ECDSA over P-224, P-256, P-384, P-521, secp256k1, brainpoolP256r1/t1 and brainpoolP384r1/t1; BIP 340 Schnorr |
| [Key exchange](docs/content/docs/exchange/index.mdx) | ECDH over the same curves; BIGN-256 Diffie-Hellman |
| [Permutations](docs/content/docs/hazmat/index.mdx) (hazmat) | Keccak-f and Keccak-p, Ascon, bash-f; RFC 9380 hash-to-curve for P-256, P-384, P-521 and secp256k1 |

The table lists only what is on `main`. MACs, KDFs, block ciphers, AEADs,
Edwards and RSA signatures, post-quantum KEMs and higher-level protocols are in
progress; see [Project status](#project-status).

## Installation

oxcrypto is not yet published to PyPI. Build it from source with
[uv](https://docs.astral.sh/uv/), Python 3.10 or newer and Rust 1.88 or newer:

```sh
git clone https://github.com/oceanus403/oxcrypto
cd oxcrypto
uv sync --locked
```

## Usage

```python
from oxcrypto import random
from oxcrypto.hash.sha2 import SHA2
from oxcrypto.password.argon2 import ARGON2
from oxcrypto.stream.chacha20 import CHACHA
from oxcrypto.xof.shake import SHAKE

SHA2.SHA256.digest(b"hello")
SHAKE.SHAKE256.digest(b"hello", length=64)

record = ARGON2.ARGON2ID.hash(b"correct horse")
assert ARGON2.ARGON2ID.verify(b"correct horse", record)

key, nonce = random.bytes(32), random.bytes(12)
ciphertext = CHACHA.CHACHA20.apply_keystream(key, nonce, b"attack at dawn")
```

Each family page in the [documentation](docs/content/docs/index.mdx) lists
the variants, parameters and limitations of every algorithm.

## Project status

oxcrypto is pre-release, and its API may change before 1.0. Coverage is
growing in waves:

1. Hashes and XOFs in depth, MACs and universal hashes, KDFs, block ciphers
   and modes, key wrap, AEADs, random generation
2. Elliptic-curve, Edwards and RSA signatures and key exchange, post-quantum
   KEMs and signatures
3. PAKEs, OPRFs, HPKE, NaCl compatibility, threshold signatures, OTP
4. X.509 and CMS, SSH keys, JOSE, COSE, PASETO, age, OpenPGP, Noise

Where no upstream crate meets the rules in
[CONTRIBUTING.md](CONTRIBUTING.md#api-contracts), for example for wiping
secret state, the algorithm is listed as **blocked** on an upstream fix. It is
not patched in this repository.

## Security

Neither oxcrypto nor this way of combining the crates has had an independent
security audit. Correctness and side-channel behavior depend on the upstream
crates; check each crate's own audit status before relying on it.
Python `bytes` passed to or returned by oxcrypto are not wiped from memory.

## Development

```sh
bun install --frozen-lockfile                     # Git hooks: Conventional Commits, formatting
uv run --locked --group test pytest -n 4 tests    # Tests
uv run --locked --only-group dev ruff check .     # Python lint
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check                         # Licenses, advisories, sources
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the API contracts and the full list of
checks. To run the documentation site locally, see [docs/README.md](docs/README.md).

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or
the [MIT license](LICENSE-MIT), at your option.

Wheels also include third-party Rust crates. Their notices are in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), and
`scripts/licenses.py finalize` writes the matching SPDX `License-Expression`
into each wheel (PEP 639, PEP 643).
