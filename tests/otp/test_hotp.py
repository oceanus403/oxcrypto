import json
from pathlib import Path

import pytest
from oxcrypto.otp.hotp import HOTP

DATA = Path(__file__).parents[1] / "data" / "otp"
RFC4226 = json.loads((DATA / "hotp.json").read_text(encoding="utf-8"))
# RFC 6238 Appendix B: TOTP at time t is HOTP at counter t // 30.
RFC6238 = json.loads((DATA / "totp.json").read_text(encoding="utf-8"))["vectors"]
SECRET = RFC4226["secret"].encode()


@pytest.mark.parametrize("vector", RFC4226["vectors"], ids=lambda v: str(v["counter"]))
def test_rfc4226(vector):
    assert HOTP.SHA1.generate(SECRET, counter=vector["counter"]) == vector["token"]
    assert HOTP.SHA1.verify(vector["token"], SECRET, counter=vector["counter"])
    assert (
        HOTP.SHA1.match(vector["token"], SECRET, counter=vector["counter"])
        == vector["counter"]
    )


@pytest.mark.parametrize("vector", RFC6238, ids=lambda v: f"{v['variant']}-{v['time']}")
def test_rfc6238_counters(vector):
    algorithm = getattr(HOTP, vector["variant"])
    secret = vector["secret"].encode()
    counter = vector["time"] // 30
    assert algorithm.generate(secret, counter=counter, digits=8) == vector["token"]
    assert algorithm.verify(vector["token"], secret, counter=counter, digits=8)
    assert (
        algorithm.match(vector["token"], secret, counter=counter, digits=8) == counter
    )


def test_window():
    token = RFC4226["vectors"][5]["token"]
    assert HOTP.SHA1.match(token, SECRET, counter=2) is None
    assert HOTP.SHA1.match(token, SECRET, counter=2, window=2) is None
    assert HOTP.SHA1.match(token, SECRET, counter=2, window=3) == 5
    assert HOTP.SHA1.match(token, SECRET, counter=6, window=10) is None
    assert HOTP.SHA1.verify(token, SECRET, counter=2, window=3) is True
    assert HOTP.SHA1.verify(token, SECRET, counter=6, window=10) is False


def test_counter_zero():
    token = RFC4226["vectors"][0]["token"]
    assert HOTP.SHA1.verify(token, SECRET, counter=0) is True
    assert HOTP.SHA1.match(token, SECRET, counter=0) == 0
    assert HOTP.SHA1.match(token, SECRET, counter=0) is not None


def test_replay():
    token = RFC4226["vectors"][3]["token"]
    accepted = HOTP.SHA1.match(token, SECRET, counter=0, window=5)
    assert accepted == 3
    assert HOTP.SHA1.match(token, SECRET, counter=accepted + 1, window=5) is None


@pytest.mark.parametrize(
    "token", ["000000", "75522", "7552240", "+55224", "７５５２２４"]
)
def test_rejects_wrong_token(token):
    assert HOTP.SHA1.verify(token, SECRET, counter=0) is False
    assert HOTP.SHA1.match(token, SECRET, counter=0) is None


def test_selectors_differ():
    assert HOTP.SHA1 != HOTP.SHA256
    assert HOTP.SHA256.generate(SECRET, counter=0) != HOTP.SHA1.generate(
        SECRET, counter=0
    )


@pytest.mark.parametrize("digits", [5, 9, 256, 2**64 - 1])
def test_invalid_digits(digits):
    with pytest.raises(ValueError, match="Digits"):
        HOTP.SHA1.generate(SECRET, counter=0, digits=digits)


def test_short_secret():
    with pytest.raises(ValueError, match="128 bits"):
        HOTP.SHA1.generate(b"x" * 15, counter=0)


def test_counter_overflow():
    with pytest.raises(ValueError, match="counter"):
        HOTP.SHA1.match("755224", SECRET, counter=2**64 - 1, window=1)
    assert HOTP.SHA1.match("000000", SECRET, counter=2**64 - 1) in (None, 2**64 - 1)


def test_types():
    with pytest.raises(TypeError):
        HOTP.SHA1.generate("secret" * 3, counter=0)
    with pytest.raises(TypeError):
        HOTP.SHA1.verify(b"755224", SECRET, counter=0)
    with pytest.raises(TypeError):
        HOTP.SHA1.match("755224", SECRET, 0)
    with pytest.raises(TypeError):
        HOTP.SHA1.generate(SECRET, 0)
    with pytest.raises(TypeError):
        HOTP.SHA1.generate(secret=SECRET, counter=0)
