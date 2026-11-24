import json
from pathlib import Path

import pytest
from oxcrypto.password.yescrypt import YESCRYPT

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "yescrypt.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["variant"])
def test_derive(vector):
    algorithm = getattr(YESCRYPT, vector["variant"])
    password = vector["password"].encode()
    actual = algorithm.derive(
        password, salt=vector["salt"].encode(), **vector["options"]
    )
    assert actual == bytes.fromhex(vector["output"])


@pytest.mark.parametrize("name", [vector["variant"] for vector in VECTORS])
def test_hash_and_verify(name):
    algorithm = getattr(YESCRYPT, name)
    password = b"example password"
    encoded = algorithm.hash(password)
    assert algorithm.verify(password, encoded)
    assert algorithm.verify(b"wrong", encoded) is False
