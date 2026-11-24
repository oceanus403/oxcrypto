import json
from pathlib import Path

import pytest
from oxcrypto.password.yescrypt import YESCRYPT

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "yescrypt.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize(
    "vector", VECTORS, ids=lambda vector: vector["options"].get("mode", "rw")
)
def test_derive(vector):
    algorithm = getattr(YESCRYPT, vector["variant"])
    password = vector["password"].encode()
    actual = algorithm.derive(
        password, salt=vector["salt"].encode(), **vector["options"]
    )
    assert actual == bytes.fromhex(vector["output"])


@pytest.mark.parametrize("name", sorted({vector["variant"] for vector in VECTORS}))
def test_hash_and_verify(name):
    algorithm = getattr(YESCRYPT, name)
    password = b"example password"
    encoded = algorithm.hash(password)
    assert algorithm.verify(password, encoded)
    assert algorithm.verify(b"wrong", encoded) is False


# Openwall yescrypt TESTS-OK via RustCrypto/yescrypt tests/mcf.rs (Rw and Worm records).
MCF_PASSWORD = b"pleaseletmein"
MCF_HASHES = [
    "$y$jD5.7$LdJMENpBABJJ3hIHjB1Bi.$HboGM6qPrsK.StKYGt6KErmUYtioHreJd98oIugoNB6",
    "$y$/B3.6$LdJMENpBABJJ3hIHjB1$h8sE4hJo.BsdlfJr0.d8bNJNPZymH7Y3kLj4aY1Rfc8",
    "$y$/A2$LdJMENpBABJJ3hIHj/$5IEld1eWdmh5lylrqHLF5dvA3ISpimEM9J1Dd05n/.3",
]


@pytest.mark.parametrize("encoded", MCF_HASHES)
def test_verify_reference_records(encoded):
    assert YESCRYPT.YESCRYPT.verify(MCF_PASSWORD, encoded)
    assert YESCRYPT.YESCRYPT.verify(b"bogus", encoded) is False


def test_hash_defaults():
    assert YESCRYPT.YESCRYPT.hash(b"password").startswith("$y$j9T$")


@pytest.mark.parametrize("mode", ["classic", "worm", "rw"])
def test_hash_options(mode):
    password = b"example password"
    encoded = YESCRYPT.YESCRYPT.hash(password, n=1024, r=8, p=1, mode=mode)
    assert encoded.startswith("$y$")
    assert YESCRYPT.YESCRYPT.verify(password, encoded)
    assert YESCRYPT.YESCRYPT.verify(b"wrong", encoded) is False


@pytest.mark.parametrize("options", [{"n": 1000}, {"r": 0}, {"p": 0}, {"mode": "fast"}])
def test_hash_rejects_invalid_options(options):
    with pytest.raises(ValueError):
        YESCRYPT.YESCRYPT.hash(b"password", **options)


@pytest.mark.parametrize(
    ("mode", "p"), [("fast", 1), ("classic", 0), ("worm", 0), ("rw", 0)]
)
def test_derive_rejects_invalid_options(mode, p):
    with pytest.raises(ValueError):
        YESCRYPT.YESCRYPT.derive(
            b"password", salt=b"salt", n=16, r=8, p=p, length=32, mode=mode
        )
