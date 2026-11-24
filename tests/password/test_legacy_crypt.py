# Vectors: John the Ripper 1.7.9, as collected in passlib 1.7.4
# tests/test_handlers.py.
import json
from pathlib import Path

import pytest
from oxcrypto.password.legacy_crypt import LEGACY_CRYPT

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "legacy_crypt.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["encoded"])
def test_verify(vector):
    algorithm = getattr(LEGACY_CRYPT, vector["variant"])
    password = vector["password"].encode()
    assert algorithm.verify(password, vector["encoded"])
    assert algorithm.verify(b"wrong", vector["encoded"]) is False


def test_des_uses_first_8_bytes():
    assert LEGACY_CRYPT.DES_CRYPT.verify(b"U*U*U*U*ignored", "CCNf8Sbh3HDfQ")


def test_verify_only():
    assert not hasattr(LEGACY_CRYPT.MD5_CRYPT, "hash")


@pytest.mark.parametrize(
    ("name", "encoded"),
    [
        ("MD5_CRYPT", "CCNf8Sbh3HDfQ"),
        ("MD5_CRYPT", "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"),
        ("DES_CRYPT", "$1$dXc3I7Rw$ctlgjDdWJLMT.qwHsWhXR1"),
        ("DES_CRYPT", ""),
        ("BSDI_CRYPT", "CCNf8Sbh3HDfQ"),
        ("BSDI_CRYPT", "_J9.."),
        ("MD5_CRYPT", "$1$dXc3I7Rw$"),
        ("MD5_CRYPT", "$1$dXc3I7Rw"),
        ("DES_CRYPT", "CC"),
        ("BSDI_CRYPT", "_J9..CCCC"),
    ],
)
def test_invalid_records(name, encoded):
    with pytest.raises(ValueError):
        getattr(LEGACY_CRYPT, name).verify(b"password", encoded)


def test_wrong_types():
    with pytest.raises(TypeError):
        LEGACY_CRYPT.MD5_CRYPT.verify("U*U*U*U*", "$1$dXc3I7Rw$ctlgjDdWJLMT.qwHsWhXR1")
