import datetime as dt
from pathlib import Path

import pytest
from oxcrypto.pki.x509 import X509
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed448 import ED448
from oxcrypto.signature.ed25519 import ED25519
from oxcrypto.signature.ml_dsa import ML_DSA
from oxcrypto.signature.rsa import RSA

DATA = Path(__file__).parents[1] / "data" / "pki"
NOW = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
LATER = dt.datetime(2036, 1, 1, tzinfo=dt.timezone.utc)
X = X509.RFC5280


def read(name):
    return (DATA / name).read_bytes()


def pkits(name):
    """NIST PKITS (2011 edition) certificate or CRL by file name."""
    data = read(name)
    return (
        X.load_der_crl(data) if name.endswith(".crl") else X.load_der_certificate(data)
    )


_RSA = RSA.generate(bits=2048)
KEYS = {
    "rsa-pkcs1": (lambda: _RSA, None),
    "rsa-pss": (lambda: _RSA, RSA.PSS_SHA384),
    "ecdsa-p256": (ECDSA.P256.generate, None),
    "ecdsa-p384": (ECDSA.P384.generate, None),
    "ed25519": (ED25519.ED25519.generate, None),
    "ed448": (ED448.ED448.generate, None),
    "ml-dsa-65": (ML_DSA.ML_DSA_65.generate, None),
}


@pytest.fixture(params=list(KEYS))
def signer(request):
    generate, algorithm = KEYS[request.param]
    return generate(), algorithm


def self_signed(key, algorithm=None, **kwargs):
    defaults = {
        "subject": "CN=Root,O=Example",
        "serial_number": 1,
        "ca": True,
        "not_valid_before": NOW,
        "not_valid_after": LATER,
    }
    return X.build_certificate(
        key.public_key(), key, algorithm=algorithm, **(defaults | kwargs)
    )
