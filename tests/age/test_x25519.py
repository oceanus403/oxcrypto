"""age X25519 decryption tests.

Known answers come from the C2SP CCTV age test kit (``age/testdata``), limited
to files whose identities are all X25519; the scrypt file checks rejection.
The key pair is the test pair from the ``age`` crate's ``src/x25519.rs``.
``DEVIATIONS`` lists the results that ``age`` 0.11.5's own test kit also expects.
"""

import base64
import copy
import hashlib
import json
import pickle
import zlib
from pathlib import Path

import pytest
from oxcrypto import InvalidTag
from oxcrypto.age.x25519 import AGE
from oxcrypto.exchange.x25519 import X25519

DATA = json.loads(
    (Path(__file__).parents[1] / "data" / "age" / "cctv_x25519.json").read_text(
        encoding="utf-8"
    )
)
ALGORITHM = AGE.X25519
SECRET = "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33"
PUBLIC = "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa"
ERRORS = {
    "armor failure": ValueError,
    "header failure": ValueError,
    "no match": InvalidTag,
    "HMAC failure": InvalidTag,
    "payload failure": InvalidTag,
}
# Rejects armor with leading whitespace; accepts stanzas without a final short line.
DEVIATIONS = {
    "armor_whitespace_outside": "header failure",
    "stanza_missing_body": "success",
    "stanza_missing_final_line": "success",
}


def file(vector):
    data = base64.b64decode(vector["file"])
    return zlib.decompress(data) if vector["compressed"] else data


@pytest.mark.parametrize("vector", DATA["vectors"], ids=lambda v: v["name"])
def test_cctv(vector):
    identities = [ALGORITHM.load_identity(i) for i in vector["identities"]]
    expect = DEVIATIONS.get(vector["name"], vector["expect"])
    if expect == "success":
        plaintext = ALGORITHM.decrypt(file(vector), identities)
        if "payload" in vector:
            assert hashlib.sha256(plaintext).hexdigest() == vector["payload"]
    else:
        with pytest.raises(ERRORS[expect]) as error:
            ALGORITHM.decrypt(file(vector), identities)
        if ERRORS[expect] is ValueError:
            assert error.type is ValueError


def test_keys():
    private = ALGORITHM.load_identity(SECRET)
    assert private == ALGORITHM.load_identity(SECRET.lower())
    assert private.algorithm == X25519.X25519
    assert ALGORITHM.recipient(private.public_key()) == PUBLIC
    assert ALGORITHM.load_recipient(PUBLIC) == private.public_key()
    assert ALGORITHM.load_recipient(PUBLIC.upper()) == private.public_key()
    assert SECRET not in repr(private)
    with pytest.raises(TypeError):
        copy.copy(private)
    with pytest.raises(TypeError):
        pickle.dumps(private)


@pytest.mark.parametrize(
    ("loader", "text"),
    [
        ("load_identity", PUBLIC),
        ("load_identity", SECRET[:-1] + "A"),
        ("load_identity", SECRET[:20] + SECRET[20:].lower()),
        ("load_identity", "AGE-SECRET-KEY-1QQQQQQQQQQ"),
        ("load_recipient", SECRET),
        ("load_recipient", ""),
        # Valid checksum, nonzero padding bits.
        (
            "load_recipient",
            "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp633hstu0",
        ),
    ],
)
def test_invalid_strings(loader, text):
    with pytest.raises(ValueError, match="Bech32"):
        getattr(ALGORITHM, loader)(text)


def test_wrong_types():
    key = X25519.X25519.generate()
    vector = DATA["vectors"][0]
    with pytest.raises(TypeError):
        ALGORITHM.load_identity(SECRET.encode())
    with pytest.raises(TypeError):
        ALGORITHM.recipient(key)
    with pytest.raises(TypeError):
        ALGORITHM.decrypt(file(vector).decode("latin-1"), [key])
    with pytest.raises(TypeError):
        ALGORITHM.decrypt(file(vector), [key.public_key()])
    with pytest.raises(TypeError):
        ALGORITHM.decrypt(file(vector), key)


def test_invalid_parameters():
    vector = next(v for v in DATA["vectors"] if v["name"] == "x25519")
    with pytest.raises(ValueError, match="identity"):
        ALGORITHM.decrypt(file(vector), [])
    scrypt = base64.b64decode(DATA["scrypt"])
    with pytest.raises(ValueError, match="scrypt") as error:
        ALGORITHM.decrypt(scrypt, [ALGORITHM.load_identity(SECRET)])
    assert error.type is ValueError


def test_identity_order():
    vector = next(v for v in DATA["vectors"] if v["name"] == "x25519")
    identities = [
        X25519.X25519.generate(),
        ALGORITHM.load_identity(vector["identities"][0]),
    ]
    plaintext = ALGORITHM.decrypt(file(vector), identities)
    assert hashlib.sha256(plaintext).hexdigest() == vector["payload"]
    with pytest.raises(InvalidTag):
        ALGORITHM.decrypt(file(vector), identities[:1])
