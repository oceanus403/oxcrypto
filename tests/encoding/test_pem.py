"""PEM vectors from the RustCrypto formats pem-rfc7468 1.0.0 tests/examples."""

import json
from pathlib import Path

import pytest
from oxcrypto.encoding.pem import PEM

VECTORS = json.loads(
    (Path(__file__).parents[1] / "data" / "encoding" / "pem.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", VECTORS, ids=lambda vector: vector["label"])
def test_vector(vector):
    der = bytes.fromhex(vector["der"])
    pem = vector["pem"].encode()
    assert PEM.RFC7468.encode(der, label=vector["label"]) == pem
    assert PEM.RFC7468.decode(pem) == (vector["label"], der)


@pytest.mark.parametrize("line_ending", ["\n", "\r\n", "\r"])
def test_line_endings(line_ending):
    pem = PEM.RFC7468.encode(b"\x00" * 64, label="TEST", line_ending=line_ending)
    assert pem.count(line_ending.encode()) == 4
    assert PEM.RFC7468.decode(pem) == ("TEST", b"\x00" * 64)


def test_empty_body_does_not_decode():
    # pem-rfc7468 1.0.0 encodes an empty body but its decoder rejects one.
    pem = PEM.RFC7468.encode(b"", label="EMPTY")
    assert pem == b"-----BEGIN EMPTY-----\n\n-----END EMPTY-----\n"
    with pytest.raises(ValueError):
        PEM.RFC7468.decode(pem)


@pytest.mark.parametrize("label", ["A--B", "A  B", "A\x00B", "A\u00e9"])
def test_invalid_label(label):
    with pytest.raises(ValueError):
        PEM.RFC7468.encode(b"data", label=label)


@pytest.mark.parametrize(
    "invalid",
    [
        b"",
        b"-----BEGIN A-----\nAAAA\n-----END B-----\n",
        b"-----BEGIN A-----\nA!AA\n-----END A-----\n",
        b"-----BEGIN A-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END A-----\n",
    ],
)
def test_invalid_document(invalid):
    with pytest.raises(ValueError):
        PEM.RFC7468.decode(invalid)


def test_invalid_line_ending():
    with pytest.raises(ValueError):
        PEM.RFC7468.encode(b"data", label="TEST", line_ending="\n\n")


def test_requires_keyword_label_and_bytes():
    with pytest.raises(TypeError):
        PEM.RFC7468.encode(b"data", "TEST")
    with pytest.raises(TypeError):
        PEM.RFC7468.encode("data", label="TEST")
    with pytest.raises(TypeError):
        PEM.RFC7468.decode("-----BEGIN A-----\n-----END A-----\n")
