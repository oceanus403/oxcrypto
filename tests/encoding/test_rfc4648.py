"""Base16, Base32 and Base64 vectors.

Sources: RFC 4648 section 10 and the RustCrypto formats crate tests (base16ct 1.0.0,
base32ct 0.3.1, base64ct 1.8.3); each vector records its source.
"""

import json
from pathlib import Path

import pytest
from oxcrypto.encoding.base16 import BASE16
from oxcrypto.encoding.base32 import BASE32
from oxcrypto.encoding.base64 import BASE64

DATA = Path(__file__).parents[1] / "data" / "encoding"
ENCODINGS = {"base16": BASE16, "base32": BASE32, "base64": BASE64}
VECTORS = [
    (ENCODINGS[name], vector)
    for name in ENCODINGS
    for vector in json.loads((DATA / f"{name}.json").read_text(encoding="utf-8"))
]


@pytest.mark.parametrize(
    ("encoding", "vector"),
    VECTORS,
    ids=lambda value: value["variant"] if isinstance(value, dict) else value.__name__,
)
def test_vector(encoding, vector):
    algorithm = getattr(encoding, vector["variant"])
    raw = bytes.fromhex(vector["raw"])
    encoded = vector["encoded"].encode()
    assert algorithm.encode(raw) == encoded
    assert algorithm.decode(encoded) == raw


@pytest.mark.parametrize(
    ("algorithm", "invalid"),
    [
        (BASE16.LOWER, b"0"),
        (BASE16.LOWER, b"AB"),
        (BASE16.UPPER, b"ab"),
        (BASE16.MIXED, b"zz"),
        (BASE32.UPPER, b"MZXW6YQ"),
        (BASE32.UPPER, b"mzxw6yq="),
        (BASE32.UPPER_UNPADDED, b"MZXW6YQ="),
        (BASE32.LOWER, b"MZXW6YQ="),
        (BASE64.STANDARD, b"Zm9v\n"),
        (BASE64.STANDARD, b"Zm9=v"),
        (BASE64.STANDARD, b"Zg"),
        (BASE64.STANDARD_UNPADDED, b"Zg=="),
        (BASE64.STANDARD, b"Zh=="),
        (BASE64.URL_SAFE, b"+/=="),
        (BASE64.STANDARD, b"-_=="),
        (BASE64.BCRYPT, b"OKC9tOTKagohutGPa6/n4ij7LQjpxAPj7tlOOOf5z4i="),
    ],
)
def test_invalid_input(algorithm, invalid):
    with pytest.raises(ValueError):
        algorithm.decode(invalid)


def test_mixed_case_hex():
    assert BASE16.MIXED.decode(b"aBcD") == b"\xab\xcd"
    with pytest.raises(ValueError):
        BASE16.MIXED.encode(b"\xab")


@pytest.mark.parametrize("algorithm", [BASE16.LOWER, BASE32.UPPER, BASE64.STANDARD])
def test_requires_bytes(algorithm):
    for method in (algorithm.encode, algorithm.decode):
        with pytest.raises(TypeError):
            method("abc")
