import json
from pathlib import Path

import pytest
from oxcrypto.password.scrypt import SCRYPT

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "scrypt.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["variant"])
def test_derive(vector):
    algorithm = getattr(SCRYPT, vector["variant"])
    password = vector["password"].encode()
    actual = algorithm.derive(
        password, salt=vector["salt"].encode(), **vector["options"]
    )
    assert actual == bytes.fromhex(vector["output"])


@pytest.mark.parametrize("name", [vector["variant"] for vector in VECTORS])
def test_hash_and_verify(name):
    algorithm = getattr(SCRYPT, name)
    password = b"example password"
    encoded = algorithm.hash(password)
    assert algorithm.verify(password, encoded)
    assert algorithm.verify(b"wrong", encoded) is False


# RustCrypto scrypt src/mcf.rs tests, generated with `mkpasswd --method=scrypt`.
MCF_PASSWORD = b"pleaseletmein"
MCF_HASH = (
    "$7$CU..../....Mq4YHD2syxYT.MsH1Ek0n1$JyHIxez0DOwm0r6.kAIohc8UFBOLU4xX8a1wGBpLrw7"
)


def test_verify_mcf_vector():
    assert SCRYPT.SCRYPT.verify(MCF_PASSWORD, MCF_HASH)
    assert SCRYPT.SCRYPT.verify(b"wrong", MCF_HASH) is False


def test_hash_defaults():
    assert SCRYPT.SCRYPT.hash(b"password").startswith("$scrypt$ln=17,r=8,p=1$")


@pytest.mark.parametrize(
    ("format", "prefix"),
    [("phc", "$scrypt$ln=10,r=4,p=2$"), ("mcf", "$7$")],
)
def test_hash_options(format, prefix):
    password = b"example password"
    encoded = SCRYPT.SCRYPT.hash(password, log_n=10, r=4, p=2, format=format)
    assert encoded.startswith(prefix)
    assert SCRYPT.SCRYPT.verify(password, encoded)
    assert SCRYPT.SCRYPT.verify(b"wrong", encoded) is False


@pytest.mark.parametrize(
    "options",
    [{"log_n": 0}, {"log_n": 64}, {"r": 0}, {"p": 0}, {"format": "crypt"}],
)
def test_hash_rejects_invalid_options(options):
    with pytest.raises(ValueError):
        SCRYPT.SCRYPT.hash(b"password", **options)


def test_verify_rejects_invalid_mcf():
    with pytest.raises(ValueError):
        SCRYPT.SCRYPT.verify(b"password", "$7$invalid")
