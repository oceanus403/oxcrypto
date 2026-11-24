import json
from pathlib import Path

import pytest
from oxcrypto import InvalidTag
from oxcrypto.paseto import PASETO, unverified_footer
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed25519 import ED25519

DATA = Path(__file__).parents[1] / "data"


def pair(key):
    return key, key.public_key()


def load(family, name):
    return json.loads((DATA / family / name).read_text(encoding="utf-8"))


# Vectors: paseto-standard/test-vectors v3.json and v4.json.
VECTORS = [(v, t) for v in ("v3", "v4") for t in load("paseto", f"{v}.json")["tests"]]


def keys(version, test):
    if "key" in test:
        return bytes.fromhex(test["key"])
    if version == "v4":
        return ED25519.ED25519.load_public_bytes(bytes.fromhex(test["public-key"]))
    return ECDSA.P384.load_public_key_pem(test["public-key-pem"].encode())


@pytest.mark.parametrize(
    ("version", "test"), VECTORS, ids=lambda x: x if isinstance(x, str) else x["name"]
)
def test_vectors(version, test):
    purpose = test["token"].split(".")[1]
    selector = getattr(PASETO, f"{version.upper()}_{purpose.upper()}")
    options = {
        "footer": test["footer"].encode(),
        "implicit_assertion": test["implicit-assertion"].encode(),
    }
    key = keys(version, test)
    if test["expect-fail"]:
        with pytest.raises((TypeError, ValueError)):
            selector.decode(test["token"], key, **options)
        return
    assert selector.decode(test["token"], key, **options) == test["payload"].encode()
    assert selector.verify(test["token"], key, **options) is True
    assert unverified_footer(test["token"]) == options["footer"]
    assert (
        selector.verify(
            test["token"],
            key,
            footer=b"other",
            implicit_assertion=options["implicit_assertion"],
        )
        is False
    )
    assert (
        selector.verify(
            test["token"], key, footer=options["footer"], implicit_assertion=b"other"
        )
        is False
    )


@pytest.mark.parametrize(
    ("selector", "private", "public"),
    [
        (PASETO.V3_LOCAL, bytes(32), bytes(32)),
        (PASETO.V4_LOCAL, bytes(32), bytes(32)),
        (PASETO.V3_PUBLIC, *pair(ECDSA.P384.generate())),
        (PASETO.V4_PUBLIC, *pair(ED25519.ED25519.generate())),
    ],
)
def test_round_trip(selector, private, public):
    token = selector.encode(
        b"message", private, footer=b"kid", implicit_assertion=b"ctx"
    )
    assert selector.decode(token, public, implicit_assertion=b"ctx") == b"message"
    assert (
        selector.decode(token, public, footer=b"kid", implicit_assertion=b"ctx")
        == b"message"
    )
    with pytest.raises(InvalidTag):
        selector.decode(token, public)
    start = token.index(".", 3) + 1
    tampered = (
        token[:start] + ("A" if token[start] != "A" else "B") + token[start + 1 :]
    )
    with pytest.raises(InvalidTag):
        selector.decode(
            tampered,
            public,
            implicit_assertion=b"ctx",
        )


def test_version_and_purpose_confusion():
    local = PASETO.V4_LOCAL.encode(b"m", bytes(32))
    with pytest.raises(InvalidTag, match="v3.local"):
        PASETO.V3_LOCAL.decode(local, bytes(32))
    signing = ED25519.ED25519.generate()
    public = PASETO.V4_PUBLIC.encode(b"m", signing)
    with pytest.raises(InvalidTag, match="v4.local"):
        PASETO.V4_LOCAL.decode(public, bytes(32))
    with pytest.raises(TypeError):
        PASETO.V4_PUBLIC.decode(public, signing.public_key().to_bytes())
    with pytest.raises(TypeError):
        PASETO.V4_LOCAL.encode(b"m", signing)
    with pytest.raises(TypeError):
        PASETO.V3_PUBLIC.encode(b"m", ECDSA.P256.generate().public_key())
    with pytest.raises(ValueError, match="P-384"):
        PASETO.V3_PUBLIC.encode(b"m", ECDSA.P256.generate())
    with pytest.raises(ValueError, match="32 bytes"):
        PASETO.V4_LOCAL.encode(b"m", bytes(16))
