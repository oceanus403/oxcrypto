import datetime as dt

import pytest
from oxcrypto.hash.sha2 import SHA2
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed448 import ED448
from oxcrypto.signature.ed25519 import ED25519
from oxcrypto.signature.rsa import RSA

from .conftest import LATER, NOW, X, pkits, read, self_signed

# Vectors: NIST PKITS 2011 (4.1.1-4.1.3, 4.4.3) and RustCrypto x509-cert rsa2048-csr.pem.


def test_pkits_signatures():
    root = pkits("TrustAnchorRootCertificate.crt")
    good = pkits("GoodCACert.crt")
    bad = pkits("BadSignedCACert.crt")
    ee = pkits("ValidCertificatePathTest1EE.crt")
    assert root.subject == "CN=Trust Anchor,O=Test Certificates 2011,C=US"
    assert good.issuer == root.subject
    assert ee.subject == "CN=Valid EE Certificate Test1,O=Test Certificates 2011,C=US"
    assert ee.serial_number == 1
    assert ee.signature_algorithm == "1.2.840.113549.1.1.11"
    assert ee.not_valid_before == dt.datetime(2010, 1, 1, 8, 30, tzinfo=dt.timezone.utc)
    assert root.verify(root.public_key()) is True
    assert good.verify(root.public_key()) is True
    assert bad.verify(root.public_key()) is False
    assert ee.verify(good.public_key()) is True
    assert ee.verify(root.public_key()) is False
    assert pkits("InvalidEESignatureTest3EE.crt").verify(good.public_key()) is False
    assert pkits("InvalidCASignatureTest2EE.crt").verify(bad.public_key()) is True
    assert X.load_pem_certificate(ee.to_pem()) == ee
    assert X.load_der_certificate(ee.to_der()).to_der() == read(
        "ValidCertificatePathTest1EE.crt"
    )
    assert "2.5.29.19" in [oid for oid, _, _ in good.extensions]


def test_pkits_crls():
    root = pkits("TrustAnchorRootCertificate.crt")
    good = pkits("GoodCACert.crt")
    crl = pkits("GoodCACRL.crl")
    assert crl.issuer == good.subject
    assert crl.verify(good.public_key()) is True
    assert crl.verify(root.public_key()) is False
    bad_ca = pkits("BadSignedCACert.crt")
    assert pkits("BadSignedCACRL.crl").verify(bad_ca.public_key()) is True
    assert pkits("BadSignedCACRL.crl").verify(good.public_key()) is False
    revoked = pkits("InvalidRevokedEETest3EE.crt").serial_number
    assert revoked in [serial for serial, _ in crl.revoked_certificates]
    assert crl.next_update == dt.datetime(2030, 12, 31, 8, 30, tzinfo=dt.timezone.utc)
    assert X.load_pem_crl(crl.to_pem()) == crl


def test_upstream_csr():
    csr = X.load_pem_csr(read("rsa2048-csr.pem"))
    assert csr.verify() is True
    assert isinstance(csr.public_key(), type(RSA.generate(bits=2048).public_key()))
    assert X.load_der_csr(csr.to_der()) == csr


def test_build_roundtrip(signer):
    key, algorithm = signer
    root = self_signed(key, algorithm)
    assert root.verify(key.public_key()) is True
    assert root.public_key() == key.public_key()
    leaf_key = ED25519.ED25519.generate()
    csr = X.build_csr(leaf_key, subject="CN=leaf.example", dns_names=["leaf.example"])
    assert csr.verify() is True
    assert X.load_pem_csr(csr.to_pem()) == csr
    leaf = X.build_certificate(
        csr.public_key(),
        key,
        subject=csr.subject,
        issuer=root,
        serial_number=2**159 - 1,
        not_valid_before=NOW,
        not_valid_after=LATER,
        dns_names=["leaf.example"],
        algorithm=algorithm,
    )
    assert leaf.issuer == "CN=Root,O=Example"
    assert leaf.serial_number == 2**159 - 1
    assert (leaf.not_valid_before, leaf.not_valid_after) == (NOW, LATER)
    assert leaf.signature_algorithm == root.signature_algorithm
    assert leaf.verify(root.public_key()) is True
    assert leaf.verify(leaf_key.public_key()) is False
    assert X.load_der_certificate(leaf.to_der()) == leaf
    assert hash(X.load_der_certificate(leaf.to_der())) == hash(leaf)
    crl = X.build_crl(
        root,
        key,
        crl_number=1,
        this_update=NOW,
        next_update=LATER,
        revoked=[(leaf.serial_number, NOW)],
        algorithm=algorithm,
    )
    assert crl.verify(key.public_key()) is True
    assert crl.verify(leaf_key.public_key()) is False
    assert crl.revoked_certificates == [(leaf.serial_number, NOW)]
    assert X.load_der_crl(crl.to_der()) == crl


def test_tampered_signature():
    key = ECDSA.P256.generate()
    der = bytearray(self_signed(key).to_der())
    der[-1] ^= 1
    assert X.load_der_certificate(bytes(der)).verify(key.public_key()) is False


def test_algorithm_selection():
    rsa = RSA.generate(bits=2048)
    assert (
        self_signed(rsa, RSA.PSS_SHA256).signature_algorithm == "1.2.840.113549.1.1.10"
    )
    p384 = ECDSA.P384.generate()
    assert self_signed(p384).signature_algorithm == "1.2.840.10045.4.3.3"
    assert self_signed(p384, SHA2.SHA512).signature_algorithm == "1.2.840.10045.4.3.4"


def test_errors():
    key = ED25519.ED25519.generate()
    root = self_signed(key)
    other = ED25519.ED25519.generate()
    for bad in (
        lambda: X.load_der_certificate(b"\x30\x00"),
        lambda: X.load_pem_certificate(root.to_der()),
        lambda: X.load_pem_crl(root.to_pem()),
        lambda: self_signed(key, subject="not a name"),
        lambda: self_signed(key, serial_number=0),
        lambda: self_signed(key, serial_number=2**160),
        lambda: self_signed(key, ca=False, path_length=1),
        lambda: self_signed(key, not_valid_before=LATER, not_valid_after=NOW),
        lambda: self_signed(key, not_valid_after=dt.datetime(2036, 1, 1)),  # noqa: DTZ001
        lambda: self_signed(key, algorithm=SHA2.SHA256),
        lambda: self_signed(RSA.generate(bits=2048), RSA.PKCS1V15_SHA1),
        lambda: self_signed(ECDSA.P256.generate(), SHA2.SHA224),
        lambda: self_signed(ED25519.ED25519PH.generate()),
        lambda: self_signed(ED448.ED448PH.generate()),
        lambda: X.build_certificate(
            key.public_key(),
            other,
            subject="CN=x",
            serial_number=2,
            not_valid_before=NOW,
            not_valid_after=LATER,
        ),
        lambda: X.build_certificate(
            other.public_key(),
            other,
            subject="CN=x",
            issuer=root,
            serial_number=2,
            not_valid_before=NOW,
            not_valid_after=LATER,
        ),
    ):
        with pytest.raises(ValueError):
            bad()
    for bad in (
        lambda: X.load_der_certificate("x"),
        lambda: root.verify(b"key"),
        lambda: X.build_csr(key.public_key(), subject="CN=x"),
        lambda: X.build_csr(object(), subject="CN=x"),
        lambda: self_signed(ECDSA.P256.generate(), RSA.PSS_SHA256),
        lambda: self_signed(key, serial_number="1"),
    ):
        with pytest.raises(TypeError):
            bad()
    assert repr(root) == 'Certificate(subject="CN=Root,O=Example")'
