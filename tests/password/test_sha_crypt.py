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
