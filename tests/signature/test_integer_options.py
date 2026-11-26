import functools

import pytest
from oxcrypto.hash.sha2 import SHA2
from oxcrypto.signature.blind_rsa import BLIND_RSA
from oxcrypto.signature.dsa import DSA
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.rsa import RSA


@functools.cache
def rsa_key():
    return RSA.generate(bits=2048)


@functools.cache
def ecdsa_signature():
    return ECDSA.P256.generate().sign(b"msg", hash=SHA2.SHA256)


OPTIONS = {
    "BLIND_RSA.generate(bits)": lambda n: BLIND_RSA.SHA384_PSS_RANDOMIZED.generate(
        bits=n
    ),
    "DSA.generate(l)": lambda n: DSA.generate(l=n),
    "DSA.generate(n)": lambda n: DSA.generate(n=n),
    "ECDSA.recover_public_key(recovery_id)": lambda n: ECDSA.P256.recover_public_key(
        ecdsa_signature(), b"msg", recovery_id=n, hash=SHA2.SHA256
    ),
    "RSA.generate(bits)": lambda n: RSA.generate(bits=n),
    "RSA.generate(public_exponent)": lambda n: RSA.generate(public_exponent=n),
    "RSA.sign(salt_length)": lambda n: rsa_key().sign(
        b"m", scheme=RSA.PSS_SHA256, salt_length=n
    ),
    "RSA.sign_prehash(salt_length)": lambda n: rsa_key().sign(
        bytes(32), scheme=RSA.PSS_SHA256, prehashed=True, salt_length=n
    ),
    "RSA.verify(salt_length)": lambda n: (
        rsa_key()
        .public_key()
        .verify(bytes(256), b"m", scheme=RSA.PSS_SHA256, salt_length=n)
    ),
    "RSA.verify_prehash(salt_length)": lambda n: (
        rsa_key()
        .public_key()
        .verify(
            bytes(256), bytes(32), scheme=RSA.PSS_SHA256, prehashed=True, salt_length=n
        )
    ),
}


@pytest.mark.parametrize("value", [-1, 2**64])
@pytest.mark.parametrize("name", OPTIONS)
def test_out_of_range_integer_option(name, value):
    option = name[name.index("(") + 1 : -1]
    with pytest.raises(ValueError, match=option):
        OPTIONS[name](value)
