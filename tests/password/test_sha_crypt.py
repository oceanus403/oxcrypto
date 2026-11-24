import json
from pathlib import Path

import pytest
from oxcrypto.password.sha_crypt import SHA_CRYPT

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "sha_crypt.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["variant"])
def test_verify(vector):
    algorithm = getattr(SHA_CRYPT, vector["variant"])
    password = vector["password"].encode()
    assert algorithm.verify(password, vector["encoded"])
    assert algorithm.verify(b"wrong", vector["encoded"]) is False


@pytest.mark.parametrize("name", [vector["variant"] for vector in VECTORS])
def test_hash_and_verify(name):
    algorithm = getattr(SHA_CRYPT, name)
    password = b"example password"
    encoded = algorithm.hash(password)
    assert algorithm.verify(password, encoded)
    assert algorithm.verify(b"wrong", encoded) is False


@pytest.mark.parametrize(
    ("name", "prefix"), [("SHA256_CRYPT", "$5$"), ("SHA512_CRYPT", "$6$")]
)
def test_hash_rounds(name, prefix):
    algorithm = getattr(SHA_CRYPT, name)
    assert algorithm.hash(b"password").startswith(f"{prefix}rounds=5000$")
    encoded = algorithm.hash(b"password", rounds=1000)
    assert encoded.startswith(f"{prefix}rounds=1000$")
    assert algorithm.verify(b"password", encoded)
    for rounds in (999, 1_000_000_000):
        with pytest.raises(ValueError):
            algorithm.hash(b"password", rounds=rounds)
