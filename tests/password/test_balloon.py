import json
from pathlib import Path

import pytest
from oxcrypto.password.balloon import BALLOON

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "password" / "balloon.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["variant"])
def test_derive(vector):
    algorithm = getattr(BALLOON, vector["variant"])
    password = vector["password"].encode()
    actual = algorithm.derive(
        password, salt=vector["salt"].encode(), **vector["options"]
    )
    assert actual == bytes.fromhex(vector["output"])


@pytest.mark.parametrize("name", [vector["variant"] for vector in VECTORS])
def test_hash_and_verify(name):
    algorithm = getattr(BALLOON, name)
    password = b"example password"
    encoded = algorithm.hash(password)
    assert algorithm.verify(password, encoded)
    assert algorithm.verify(b"wrong", encoded) is False


# No published Balloon vectors exist for digests other than SHA-256; these
# tests check the digest wiring (output size, separation, round trip).
DIGESTS = {
    "sha256": 32,
    "sha384": 48,
    "sha512": 64,
    "sha3-256": 32,
    "sha3-384": 48,
    "sha3-512": 64,
}
VARIANTS = sorted({vector["variant"] for vector in VECTORS})
COSTS = {"space_cost": 16, "time_cost": 1, "parallelism": 1}


@pytest.mark.parametrize("name", VARIANTS)
def test_derive_digests(name):
    algorithm = getattr(BALLOON, name)
    outputs = {
        digest: algorithm.derive(b"password", salt=b"salt", digest=digest, **COSTS)
        for digest in DIGESTS
    }
    assert {digest: len(output) for digest, output in outputs.items()} == DIGESTS
    assert len(set(outputs.values())) == len(DIGESTS)
    assert outputs["sha256"] == algorithm.derive(b"password", salt=b"salt", **COSTS)


@pytest.mark.parametrize("name", VARIANTS)
@pytest.mark.parametrize("digest", sorted(DIGESTS))
def test_hash_options(name, digest):
    algorithm = getattr(BALLOON, name)
    password = b"example password"
    encoded = algorithm.hash(password, digest=digest, **COSTS)
    assert "$s=16,t=1,p=1$" in encoded
    assert algorithm.verify(password, encoded, digest=digest)
    assert algorithm.verify(b"wrong", encoded, digest=digest) is False
    other = "sha512" if digest == "sha256" else "sha256"
    assert algorithm.verify(password, encoded, digest=other) is False


def test_hash_defaults():
    assert BALLOON.BALLOON.hash(b"password").startswith("$balloon$v=1$s=1024,t=3,p=1$")


@pytest.mark.parametrize(
    "options", [{"space_cost": 0}, {"time_cost": 0}, {"digest": "md5"}]
)
def test_invalid_options(options):
    with pytest.raises(ValueError):
        BALLOON.BALLOON.hash(b"password", **options)
    with pytest.raises(ValueError):
        BALLOON.BALLOON.derive(b"password", salt=b"salt", **(COSTS | options))
