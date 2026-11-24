import pytest
from oxcrypto.password.argon2 import ARGON2, Parameters
from oxcrypto.password.balloon import BALLOON
from oxcrypto.password.bcrypt import BCRYPT
from oxcrypto.password.bcrypt_pbkdf import BCRYPT_PBKDF
from oxcrypto.password.pbkdf2 import PBKDF2
from oxcrypto.password.scrypt import SCRYPT
from oxcrypto.password.sha_crypt import SHA_CRYPT
from oxcrypto.password.yescrypt import YESCRYPT

SALT = bytes(16)
OPTIONS = {
    "ARGON2.hash(version)": lambda n: ARGON2.ARGON2ID.hash(b"pw", version=n),
    "ARGON2.derive(length)": lambda n: ARGON2.ARGON2ID.derive(
        b"pw", salt=SALT, params=Parameters(8, 1, 1), length=n
    ),
    "BCRYPT.hash(cost)": lambda n: BCRYPT.BCRYPT_2B.hash(b"pw", cost=n),
    "PBKDF2.hash(rounds)": lambda n: PBKDF2.PBKDF2_SHA256.hash(b"pw", rounds=n),
    "SHA_CRYPT.hash(rounds)": lambda n: SHA_CRYPT.SHA256_CRYPT.hash(b"pw", rounds=n),
}
COSTS = {
    "Parameters": (Parameters, {"memory_cost": 8, "time_cost": 1, "parallelism": 1}),
    "BALLOON.hash": (
        lambda **k: BALLOON.BALLOON.hash(b"pw", **k),
        {"space_cost": 8, "time_cost": 1, "parallelism": 1},
    ),
    "BALLOON.derive": (
        lambda **k: BALLOON.BALLOON.derive(b"pw", salt=SALT, **k),
        {"space_cost": 8, "time_cost": 1, "parallelism": 1},
    ),
    "BCRYPT_PBKDF.derive": (
        lambda **k: BCRYPT_PBKDF.BCRYPT_PBKDF.derive(b"pw", salt=SALT, **k),
        {"rounds": 1, "length": 32},
    ),
    "PBKDF2.derive": (
        lambda **k: PBKDF2.PBKDF2_SHA256.derive(b"pw", salt=SALT, **k),
        {"rounds": 1, "length": 32},
    ),
    "SCRYPT.hash": (
        lambda **k: SCRYPT.SCRYPT.hash(b"pw", **k),
        {"log_n": 1, "r": 1, "p": 1},
    ),
    "SCRYPT.derive": (
        lambda **k: SCRYPT.SCRYPT.derive(b"pw", salt=SALT, **k),
        {"log_n": 1, "r": 1, "p": 1, "length": 32},
    ),
    "YESCRYPT.hash": (
        lambda **k: YESCRYPT.YESCRYPT.hash(b"pw", **k),
        {"n": 16, "r": 1, "p": 1},
    ),
    "YESCRYPT.derive": (
        lambda **k: YESCRYPT.YESCRYPT.derive(b"pw", salt=SALT, **k),
        {"n": 16, "r": 1, "p": 1, "length": 32},
    ),
}
for function, (call, valid) in COSTS.items():
    for option in valid:
        OPTIONS[f"{function}({option})"] = lambda n, c=call, v=valid, o=option: c(
            **(v | {o: n})
        )


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
