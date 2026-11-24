import json
from pathlib import Path

import pytest
from oxcrypto.password.bcrypt_pbkdf import BCRYPT_PBKDF

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "bcrypt_pbkdf.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["variant"])
def test_derive(vector):
    algorithm = getattr(BCRYPT_PBKDF, vector["variant"])
    password = vector["password"].encode()
    actual = algorithm.derive(
        password, salt=vector["salt"].encode(), **vector["options"]
    )
    assert actual == bytes.fromhex(vector["output"])
