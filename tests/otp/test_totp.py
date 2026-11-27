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
    assert algorithm.verify(vector["token"], secret, time=moment, digits=8)
    assert algorithm.match(vector["token"], secret, time=moment, digits=8) == (
        moment // 30
    )


def test_skew():
    token = TOTP.SHA1.generate(SECRET, time=59)
    assert TOTP.SHA1.match(token, SECRET, time=59 + 30) == 1
    assert TOTP.SHA1.match(token, SECRET, time=59 + 30, skew=0) is None
    assert TOTP.SHA1.match(token, SECRET, time=59 + 60) is None
    assert TOTP.SHA1.match(token, SECRET, time=59 + 60, skew=2) == 1
    assert TOTP.SHA1.verify(token, SECRET, time=59 + 30) is True
    assert TOTP.SHA1.verify(token, SECRET, time=59 + 30, skew=0) is False


def test_period():
    token = TOTP.SHA1.generate(SECRET, time=59, period=60)
    assert token == TOTP.SHA1.generate(SECRET, time=0, period=60)
    assert TOTP.SHA1.verify(token, SECRET, time=0, period=60, skew=0) is True
    assert TOTP.SHA1.match(token, SECRET, time=0, period=60, skew=0) == 0


def test_current_time():
    token = TOTP.SHA256.generate(SECRET)
    assert TOTP.SHA256.verify(token, SECRET) is True
    step = TOTP.SHA256.match(token, SECRET)
    assert step is not None
    assert abs(step - int(time.time()) // 30) <= 1


def test_rejects_wrong_token():
    assert TOTP.SHA1.verify("287081", SECRET, time=59) is False
    assert TOTP.SHA1.match("287081", SECRET, time=59) is None
    assert TOTP.SHA1.match("abcdef", SECRET, time=59) is None


def test_invalid_parameters():
    with pytest.raises(ValueError, match="Step"):
        TOTP.SHA1.generate(SECRET, time=0, period=0)
    with pytest.raises(ValueError, match="Digits"):
        TOTP.SHA1.verify("0" * 10, SECRET, time=0, digits=10)
    with pytest.raises(ValueError, match="Digits"):
        TOTP.SHA1.generate(SECRET, time=0, digits=256)
    with pytest.raises(ValueError, match="128 bits"):
        TOTP.SHA1.generate(b"", time=0)
    with pytest.raises(ValueError, match="period"):
        TOTP.SHA1.match("000000", SECRET, time=2**64 - 1, period=1)


def test_types():
    with pytest.raises(TypeError):
        TOTP.SHA1.generate(bytearray(SECRET), time=0)
    with pytest.raises(TypeError):
        TOTP.SHA1.verify(287082, SECRET, time=0)
    with pytest.raises(TypeError):
        TOTP.SHA1.generate(SECRET, 0)
