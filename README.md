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

The hash API supports SHA-2, SHA-3, and Keccak. The XOF API supports SHAKE. The password API supports Argon2.

## Build and test

With Python 3.10+ and Rust 1.88+ in a virtual environment:

```sh
python -m pip install .
python -m unittest discover -s tests
```
