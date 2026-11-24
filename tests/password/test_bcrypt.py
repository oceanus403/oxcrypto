# Vectors: Openwall crypt_blowfish 1.3 wrapper.c and pyca/bcrypt
# tests/test_bcrypt.py ($2y$).
import json
from pathlib import Path

import pytest
from oxcrypto.password.bcrypt import BCRYPT

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "bcrypt.json").read_text(
        encoding="utf-8"
    )
)
PREFIXES = [("BCRYPT_2A", "$2a$"), ("BCRYPT_2B", "$2b$"), ("BCRYPT_2Y", "$2y$")]


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["encoded"])
def test_verify(vector):
    algorithm = getattr(BCRYPT, vector["variant"])
    password = bytes.fromhex(vector["password"])
    assert algorithm.verify(password, vector["encoded"])
    assert algorithm.verify(b"wrong", vector["encoded"]) is False


@pytest.mark.parametrize(("name", "prefix"), PREFIXES)
def test_hash_and_verify(name, prefix):
    algorithm = getattr(BCRYPT, name)
    encoded = algorithm.hash(b"example password", cost=4)
    assert encoded.startswith(f"{prefix}04$")
    assert len(encoded) == 60
    assert algorithm.verify(b"example password", encoded)
    assert algorithm.verify(b"wrong", encoded) is False


def test_default_cost():
    assert BCRYPT.BCRYPT_2B.hash(b"password").startswith("$2b$12$")


@pytest.mark.parametrize("cost", [3, 32])
def test_invalid_cost(cost):
    with pytest.raises(ValueError):
        BCRYPT.BCRYPT_2B.hash(b"password", cost=cost)


def test_password_truncated_at_72_bytes():
    password = bytes(range(1, 73))
    encoded = BCRYPT.BCRYPT_2B.hash(password, cost=4)
    assert BCRYPT.BCRYPT_2B.verify(password + b"ignored", encoded)
    assert BCRYPT.BCRYPT_2B.verify(password[:71], encoded) is False


def test_other_version_does_not_verify():
    encoded = BCRYPT.BCRYPT_2A.hash(b"password", cost=4)
    assert BCRYPT.BCRYPT_2B.verify(b"password", encoded) is False
    assert BCRYPT.BCRYPT_2B.verify(b"password", "$2b$" + encoded[4:])


@pytest.mark.parametrize(
    "encoded",
    ["", "not a bcrypt record", "$5$rounds=5000$x$y", "$2b$04$short"],
)
def test_invalid_records(encoded):
    with pytest.raises(ValueError):
        BCRYPT.BCRYPT_2B.verify(b"password", encoded)


def test_wrong_types():
    with pytest.raises(TypeError):
        BCRYPT.BCRYPT_2B.hash("password")
    with pytest.raises(TypeError):
        BCRYPT.BCRYPT_2B.verify("password", BCRYPT.BCRYPT_2B.hash(b"x", cost=4))
    with pytest.raises(TypeError):
        BCRYPT.BCRYPT_2B.hash(b"password", 4)
