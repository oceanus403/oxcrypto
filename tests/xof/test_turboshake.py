import json
from pathlib import Path

import pytest
from oxcrypto.xof.turboshake import TURBOSHAKE

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "xof" / "turboshake.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["variant"])
def test_digest(vector):
    algorithm = getattr(TURBOSHAKE, vector["variant"])
    data = bytes.fromhex(vector["input"])
    expected = bytes.fromhex(vector["output"])
    options = vector["options"]
    assert algorithm.digest(data, len(expected), **options) == expected
    assert (
        algorithm.digest_chunks(iter((data[:1], data[1:])), len(expected), **options)
        == expected
    )


def test_default_domain_separation():
    for algorithm in (TURBOSHAKE.TURBOSHAKE128, TURBOSHAKE.TURBOSHAKE256):
        assert algorithm.digest(b"abc", 32) == algorithm.digest(
            b"abc", 32, domain_separation=0x1F
        )


@pytest.mark.parametrize("domain_separation", [-1, 0x00, 0x80, 0xFF, 0x100])
def test_invalid_domain_separation(domain_separation):
    with pytest.raises(ValueError, match="domain_separation"):
        TURBOSHAKE.TURBOSHAKE128.digest(b"", 32, domain_separation=domain_separation)
    with pytest.raises(ValueError, match="domain_separation"):
        TURBOSHAKE.TURBOSHAKE256.new(domain_separation=domain_separation)
