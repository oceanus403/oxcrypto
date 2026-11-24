# oxcrypto

Rust-based cryptographic infrastructure for Python, powered by RustCrypto.

Import a family module and select an algorithm by name. Every algorithm in a
family shares the same operations. Each call starts a fresh computation.
Inputs and outputs are `bytes`.

```python
from oxcrypto.hash.sha2 import SHA2

algorithm = SHA2.SHA256
algorithm.digest(b"hello")
algorithm.digest_chunks(chunks)
```

The hash API supports SHA-2, SHA-3, Keccak, SHA-1, BLAKE3, BLAKE2, MD5, RIPEMD, collision-checked SHA-1, Whirlpool, MD4, SM3, MD2, Tiger, Grøstl, Shabal, Streebog, BelT, GOST R 34.11-94, Skein, JH, FSB, Kupyna, Ascon-Hash256, and Bash hash. The XOF API supports SHAKE. The password API supports Argon2.

## Build and test

With Python 3.10+ and Rust 1.88+ in a virtual environment:

```sh
python -m pip install .
python -m unittest discover -s tests
```
