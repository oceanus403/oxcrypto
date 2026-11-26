import pytest
from oxcrypto.pki.cms import CMS
from oxcrypto.signature.ed448 import ED448
from oxcrypto.signature.ed25519 import ED25519

from .conftest import read, self_signed

# Vectors: NIST PKITS 2011 SignedValidSignaturesTest1 (detached S/MIME signature) and the
# OpenSSL-generated sd.cms from RustCrypto cms tests.
S = CMS.SIGNED_DATA


def test_pkits_detached():
    signed = read("SignedValidSignaturesTest1.p7s")
    content = read("SignedValidSignaturesTest1.content")
    assert S.content(signed) is None
    signer = next(c for c in S.certificates(signed) if "Valid EE" in c.subject)
    assert S.verify(signed, certificate=signer, content=content) is True
    assert S.verify(signed, certificate=signer, content=content + b"x") is False
    other = next(c for c in S.certificates(signed) if c != signer)
    assert S.verify(signed, certificate=other, content=content) is False


def test_openssl_attached():
    signed = read("openssl_signed_data.der")
    (cert,) = S.certificates(signed)
    assert S.content(signed).startswith(b"Lorem ipsum")
    assert S.verify(signed, certificate=cert) is True


def test_roundtrip(signer):
    key, algorithm = signer
    cert = self_signed(key, algorithm, ca=False)
    if isinstance(key.public_key(), type(ED448.ED448.generate().public_key())):
        with pytest.raises(ValueError, match="id-shake256-len"):
            S.sign(b"m", certificate=cert, private_key=key)
        return
    extra = self_signed(ED25519.ED25519.generate())
    attached = S.sign(
        b"m",
        certificate=cert,
        private_key=key,
        algorithm=algorithm,
        certificates=[extra],
    )
    assert S.content(attached) == b"m"
    assert S.certificates(attached) == [cert, extra] or S.certificates(attached) == [
        extra,
        cert,
    ]
    assert S.verify(attached, certificate=cert) is True
    assert S.verify(attached, certificate=extra) is False
    detached = S.sign(
        b"m", certificate=cert, private_key=key, algorithm=algorithm, detached=True
    )
    assert S.content(detached) is None
    assert S.verify(detached, certificate=cert, content=b"m") is True
    assert S.verify(detached, certificate=cert, content=b"n") is False
    tampered = bytearray(attached)
    tampered[tampered.index(b"m", 20)] ^= 1
    assert S.verify(bytes(tampered), certificate=cert) is False


def test_errors():
    key = ED25519.ED25519.generate()
    cert = self_signed(key)
    signed = S.sign(b"m", certificate=cert, private_key=key)
    assert S.verify(b"\x30\x00", certificate=cert) is False
    assert S.verify(cert.to_der(), certificate=cert) is False
    for bad in (
        lambda: S.verify(signed, certificate=cert, content=b"m"),
        lambda: S.verify(
            S.sign(b"m", certificate=cert, private_key=key, detached=True),
            certificate=cert,
        ),
        lambda: S.sign(b"m", certificate=cert, private_key=ED25519.ED25519.generate()),
    ):
        with pytest.raises(ValueError):
            bad()
    for bad in (
        lambda: S.sign(b"m", certificate=cert.to_der(), private_key=key),
        lambda: S.sign(b"m", certificate=cert, private_key=key.public_key()),
    ):
        with pytest.raises(TypeError):
            bad()
