import pytest
from oxcrypto.otp.hotp import HOTP
from oxcrypto.otp.totp import TOTP

SECRET = bytes(20)
OPTIONS = {}
for method in ("generate", "verify", "match"):
    token = () if method == "generate" else ("000000",)
    hotp = ["counter", "digits"] + ([] if method == "generate" else ["window"])
    totp = ["time", "digits", "period"] + ([] if method == "generate" else ["skew"])
    for option in hotp:
        OPTIONS[f"HOTP.{method}({option})"] = lambda n, m=method, t=token, o=option: (
            getattr(HOTP.SHA1, m)(SECRET, *t, **{"counter": 0, o: n})
        )
    for option in totp:
        OPTIONS[f"TOTP.{method}({option})"] = lambda n, m=method, t=token, o=option: (
            getattr(TOTP.SHA1, m)(SECRET, *t, **{o: n})
        )


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
