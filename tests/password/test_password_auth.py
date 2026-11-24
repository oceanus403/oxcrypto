# Vectors: Argon2 reference implementation PHC strings
# (tests/data/password/argon2_reference.json) and the scrypt and PBKDF2
# records produced by oxcrypto's own selectors, which have their own vectors.
import json
from pathlib import Path

import pytest
from oxcrypto.password.argon2 import ARGON2, Parameters
from oxcrypto.password.balloon import BALLOON
from oxcrypto.password.password_auth import PASSWORD_AUTH
from oxcrypto.password.pbkdf2 import PBKDF2
from oxcrypto.password.scrypt import SCRYPT

AUTH = PASSWORD_AUTH.PASSWORD_AUTH
ARGON2_VECTORS = json.loads(
    (
        Path(__file__).parents[1] / "data" / "password" / "argon2_reference.json"
    ).read_text(encoding="utf-8")
)
PASSWORD = b"example password"
FAST_ARGON2 = Parameters(memory_cost=1024, time_cost=1, parallelism=1)


def test_hash_uses_current_recommendation():
    encoded = AUTH.hash(PASSWORD)
    assert encoded.startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert AUTH.verify(PASSWORD, encoded)
    assert AUTH.verify(b"wrong", encoded) is False
    assert AUTH.needs_rehash(encoded) is False
    assert ARGON2.ARGON2ID.verify(PASSWORD, encoded)


@pytest.mark.parametrize("variant", sorted(ARGON2_VECTORS["hashes"]))
def test_verify_argon2_reference_records(variant):
    encoded = ARGON2_VECTORS["hashes"][variant]
    password = ARGON2_VECTORS["password"].encode("ascii")
    assert AUTH.verify(password, encoded)
    assert AUTH.verify(b"wrong", encoded) is False
    assert AUTH.needs_rehash(encoded)


@pytest.mark.parametrize(
    "make",
    [
        lambda: ARGON2.ARGON2I.hash(PASSWORD, params=FAST_ARGON2),
        lambda: SCRYPT.SCRYPT.hash(PASSWORD, log_n=10, r=8, p=1),
        lambda: PBKDF2.PBKDF2_SHA256.hash(PASSWORD, rounds=1000),
        lambda: PBKDF2.PBKDF2_SHA512.hash(PASSWORD, rounds=1000),
    ],
    ids=["argon2i", "scrypt", "pbkdf2-sha256", "pbkdf2-sha512"],
)
def test_detects_scheme(make):
    encoded = make()
    assert AUTH.verify(PASSWORD, encoded)
    assert AUTH.verify(b"wrong", encoded) is False
    assert AUTH.needs_rehash(encoded)


def test_unsupported_scheme_does_not_verify():
    encoded = BALLOON.BALLOON.hash(PASSWORD, space_cost=16, time_cost=1)
    assert AUTH.verify(PASSWORD, encoded) is False


def test_stronger_argon2id_parameters_need_rehash():
    encoded = ARGON2.ARGON2ID.hash(PASSWORD, params=FAST_ARGON2)
    assert AUTH.needs_rehash(encoded)


def test_old_argon2_version_needs_rehash():
    params = Parameters(memory_cost=19_456, time_cost=2, parallelism=1)
    current = ARGON2.ARGON2ID.hash(PASSWORD, params=params)
    assert AUTH.needs_rehash(current) is False
    old = ARGON2.ARGON2ID.hash(PASSWORD, params=params, version=16)
    assert AUTH.needs_rehash(old)
    assert AUTH.needs_rehash(old.replace("$v=16$", "$"))


@pytest.mark.parametrize("encoded", ["", "not a PHC string", "$5$rounds=5000$x$y"])
def test_invalid_records(encoded):
    with pytest.raises(ValueError):
        AUTH.verify(PASSWORD, encoded)
    with pytest.raises(ValueError):
        AUTH.needs_rehash(encoded)


def test_wrong_types():
    with pytest.raises(TypeError):
        AUTH.verify("password", AUTH.hash(PASSWORD))
    with pytest.raises(TypeError):
        AUTH.needs_rehash(b"$argon2id$")
