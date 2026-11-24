import copy
import json
import pickle
from pathlib import Path

import pytest

DATA = Path(__file__).parents[1] / "data"


def load(family, name):
    return json.loads((DATA / family / name).read_text(encoding="utf-8"))


def _length(size):
    return bytes([size]) if size < 128 else bytes([0x81, size])


def pkcs8_v2(der, public):
    """Turn a short-form v1 PKCS#8 document into v2 with an embedded public key."""
    body = bytearray(der[2:])
    body[2] = 1
    body += b"\x81" + _length(len(public) + 1) + b"\x00" + public
    return b"\x30" + _length(len(body)) + bytes(body)


def check_key_contract(algorithm, private_size, public_size):
    private = algorithm.generate()
    public = private.public_key()
    assert private.algorithm == algorithm
    assert public.algorithm == algorithm
    raw = private.to_bytes()
    assert len(raw) == private_size
    assert len(public.to_bytes()) == public_size
    assert algorithm.generate() != private
    assert algorithm.load_private_bytes(raw) == private
    assert algorithm.load_public_bytes(public.to_bytes()) == public
    assert private != raw
    assert public != public.to_bytes()

    assert algorithm.load_private_der(private.to_der()) == private
    assert algorithm.load_private_pem(private.to_pem()) == private
    assert private.to_pem().startswith(b"-----BEGIN PRIVATE KEY-----\n")
    assert (
        algorithm.load_private_der(pkcs8_v2(private.to_der(), public.to_bytes()))
        == private
    )
    other = algorithm.generate().public_key().to_bytes()
    encrypted = private.to_der(password=b"correct horse")
    assert algorithm.load_private_der(encrypted, password=b"correct horse") == private
    pem = private.to_pem(format="pkcs8", password=b"correct horse")
    assert pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
    assert algorithm.load_private_pem(pem, password=b"correct horse") == private
    assert algorithm.load_public_der(public.to_der()) == public
    assert algorithm.load_public_pem(public.to_pem(format="spki")) == public
    assert public.to_pem().startswith(b"-----BEGIN PUBLIC KEY-----\n")

    for bad in (
        lambda: algorithm.load_private_der(encrypted, password=b"wrong"),
        lambda: algorithm.load_private_der(encrypted),
        lambda: algorithm.load_private_der(private.to_der(), password=b"pw"),
        lambda: algorithm.load_private_pem(pem),
        lambda: algorithm.load_private_der(b"\x30\x00"),
        lambda: algorithm.load_private_der(pkcs8_v2(private.to_der(), other)),
        lambda: algorithm.load_private_pem(b"not pem"),
        lambda: algorithm.load_public_der(private.to_der()),
        lambda: algorithm.load_public_pem(private.to_pem()),
        lambda: algorithm.load_private_bytes(raw[:-1]),
        lambda: algorithm.load_public_bytes(public.to_bytes() + b"\x00"),
        lambda: private.to_der(format="pkcs1"),
        lambda: private.to_der(password=b""),
        lambda: public.to_der(format="pkcs8"),
        lambda: public.to_pem(format="sec1"),
    ):
        with pytest.raises(ValueError):
            bad()
    for bad in (
        lambda: algorithm.load_private_bytes(bytearray(raw)),
        lambda: algorithm.load_public_bytes("00"),
        lambda: algorithm.load_private_der(private.to_der(), password="pw"),
        lambda: private.to_der(format=1),
    ):
        with pytest.raises(TypeError):
            bad()

    assert raw.hex() not in repr(private)
    assert repr(private).startswith(type(private).__name__ + "(")
    for operation in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            operation(private)
    with pytest.raises(TypeError):
        hash(private)
