import pytest
from oxcrypto.signature.ed25519 import ED25519
from oxcrypto.ssh.openssh import OPENSSH

CA = ED25519.ED25519.generate()
KEY = CA.public_key()
CERTIFICATE = OPENSSH.OPENSSH.sign_certificate(
    CA, KEY, principals=["a"], valid_after=0, valid_before=1
)


def sign(**options):
    return OPENSSH.OPENSSH.sign_certificate(
        CA, KEY, **{"principals": ["a"], "valid_after": 0, "valid_before": 1, **options}
    )


OPTIONS = {
    "sign_certificate(valid_after)": lambda n: sign(valid_after=n),
    "sign_certificate(valid_before)": lambda n: sign(valid_before=n),
    "sign_certificate(serial)": lambda n: sign(serial=n),
    "Certificate.verify(timestamp)": lambda n: CERTIFICATE.verify(KEY, timestamp=n),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
