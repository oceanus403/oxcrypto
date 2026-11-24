import json
import time
from pathlib import Path

import pytest
from oxcrypto.otp.totp import TOTP

DATA = Path(__file__).parents[1] / "data" / "otp" / "totp.json"
RFC6238 = json.loads(DATA.read_text(encoding="utf-8"))["vectors"]
SECRET = RFC6238[0]["secret"].encode()


@pytest.mark.parametrize("vector", RFC6238, ids=lambda v: f"{v['variant']}-{v['time']}")
def test_rfc6238(vector):
    algorithm = getattr(TOTP, vector["variant"])
    secret = vector["secret"].encode()
    moment = vector["time"]
    assert algorithm.generate(secret, time=moment, digits=8) == vector["token"]
    assert algorithm.verify(secret, vector["token"], time=moment, digits=8)
    assert algorithm.match(secret, vector["token"], time=moment, digits=8) == (
        moment // 30
    )


def test_skew():
    token = TOTP.SHA1.generate(SECRET, time=59)
    assert TOTP.SHA1.match(SECRET, token, time=59 + 30) == 1
    assert TOTP.SHA1.match(SECRET, token, time=59 + 30, skew=0) is None
    assert TOTP.SHA1.match(SECRET, token, time=59 + 60) is None
    assert TOTP.SHA1.match(SECRET, token, time=59 + 60, skew=2) == 1
    assert TOTP.SHA1.verify(SECRET, token, time=59 + 30) is True
    assert TOTP.SHA1.verify(SECRET, token, time=59 + 30, skew=0) is False


def test_period():
    token = TOTP.SHA1.generate(SECRET, time=59, period=60)
    assert token == TOTP.SHA1.generate(SECRET, time=0, period=60)
    assert TOTP.SHA1.verify(SECRET, token, time=0, period=60, skew=0) is True
    assert TOTP.SHA1.match(SECRET, token, time=0, period=60, skew=0) == 0


def test_current_time():
    token = TOTP.SHA256.generate(SECRET)
    assert TOTP.SHA256.verify(SECRET, token) is True
    step = TOTP.SHA256.match(SECRET, token)
    assert step is not None
    assert abs(step - int(time.time()) // 30) <= 1


def test_rejects_wrong_token():
    assert TOTP.SHA1.verify(SECRET, "287081", time=59) is False
    assert TOTP.SHA1.match(SECRET, "287081", time=59) is None
    assert TOTP.SHA1.match(SECRET, "abcdef", time=59) is None


def test_invalid_parameters():
    with pytest.raises(ValueError, match="Step"):
        TOTP.SHA1.generate(SECRET, time=0, period=0)
    with pytest.raises(ValueError, match="Digits"):
        TOTP.SHA1.verify(SECRET, "0" * 10, time=0, digits=10)
    with pytest.raises(ValueError, match="Digits"):
        TOTP.SHA1.generate(SECRET, time=0, digits=256)
    with pytest.raises(ValueError, match="128 bits"):
        TOTP.SHA1.generate(b"", time=0)
    with pytest.raises(ValueError, match="period"):
        TOTP.SHA1.match(SECRET, "000000", time=2**64 - 1, period=1)


def test_types():
    with pytest.raises(TypeError):
        TOTP.SHA1.generate(bytearray(SECRET), time=0)
    with pytest.raises(TypeError):
        TOTP.SHA1.verify(SECRET, 287082, time=0)
    with pytest.raises(TypeError):
        TOTP.SHA1.generate(SECRET, 0)
