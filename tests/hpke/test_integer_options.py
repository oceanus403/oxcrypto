import pytest
from oxcrypto.hpke import AEAD, KDF, KEM, CipherSuite

SUITE = CipherSuite(
    KEM.DHKEM_X25519_HKDF_SHA256, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305
)
RECIPIENT = KEM.DHKEM_X25519_HKDF_SHA256.generate()
ENC, SENDER = SUITE.setup_sender(RECIPIENT.public_key())
RECEIVER = SUITE.setup_receiver(RECIPIENT, ENC)
OPTIONS = {
    "SenderContext.export(length)": lambda n: SENDER.export(b"x", n),
    "ReceiverContext.export(length)": lambda n: RECEIVER.export(b"x", n),
    "CipherSuite.send_export(length)": lambda n: SUITE.send_export(
        RECIPIENT.public_key(), b"x", n
    ),
    "CipherSuite.receive_export(length)": lambda n: SUITE.receive_export(
        RECIPIENT, ENC, b"x", n
    ),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
