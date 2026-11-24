import json
from pathlib import Path

import pytest
from oxcrypto.password.pbkdf2 import PBKDF2

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "pbkdf2.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["variant"])
def test_derive(vector):
    algorithm = getattr(PBKDF2, vector["variant"])
    password = vector["password"].encode()
    actual = algorithm.derive(
        password, salt=vector["salt"].encode(), **vector["options"]
    )
    assert actual == bytes.fromhex(vector["output"])


PHC = {
    "PBKDF2_SHA256": ("pbkdf2-sha256", 600_000),
    "PBKDF2_SHA512": ("pbkdf2-sha512", 210_000),
}
DERIVE_ONLY = sorted({vector["variant"] for vector in VECTORS} - PHC.keys())


@pytest.mark.parametrize("name", sorted(PHC))
def test_hash_and_verify(name):
    algorithm = getattr(PBKDF2, name)
    ident, rounds = PHC[name]
    password = b"example password"
    encoded = algorithm.hash(password)
    assert encoded.startswith(f"${ident}$i={rounds},l=32$")
    assert algorithm.verify(password, encoded)
    assert algorithm.verify(b"wrong", encoded) is False


@pytest.mark.parametrize("name", sorted(PHC))
def test_hash_rounds(name):
    algorithm = getattr(PBKDF2, name)
    encoded = algorithm.hash(b"password", rounds=1000)
    assert encoded.startswith(f"${PHC[name][0]}$i=1000,l=32$")
    assert algorithm.verify(b"password", encoded)
    with pytest.raises(ValueError):
        algorithm.hash(b"password", rounds=999)


@pytest.mark.parametrize("name", DERIVE_ONLY)
def test_derive_only_variants_reject_phc(name):
    algorithm = getattr(PBKDF2, name)
    with pytest.raises(ValueError):
        algorithm.hash(b"password")
    encoded = PBKDF2.PBKDF2_SHA256.hash(b"password", rounds=1000)
    assert algorithm.verify(b"password", encoded) is False
