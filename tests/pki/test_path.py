import datetime as dt

import pytest
from oxcrypto import PathValidationError
from oxcrypto.pki.path import WEBPKI
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed25519 import ED25519

from .conftest import LATER, NOW, X, pkits, self_signed

# Vectors: NIST PKITS 2011 4.1.1 (valid), 4.1.2-4.1.3 (bad signatures), 4.2.2 (expired EE),
# 4.4.3 (revoked EE).
TIME = dt.datetime(2020, 1, 1, tzinfo=dt.UTC)


def pkits_validate(name, **kwargs):
    kwargs = {
        "trust_anchors": [pkits("TrustAnchorRootCertificate.crt")],
        "intermediates": [pkits("GoodCACert.crt"), pkits("BadSignedCACert.crt")],
        "time": TIME,
    } | kwargs
    return WEBPKI.SERVER_AUTH.validate(pkits(name), **kwargs)


def test_pkits_valid():
    path = pkits_validate("ValidCertificatePathTest1EE.crt")
    assert [cert.subject.split(",")[0] for cert in path] == [
        "CN=Valid EE Certificate Test1",
        "CN=Good CA",
        "CN=Trust Anchor",
    ]
    crls = [pkits("TrustAnchorRootCRL.crl"), pkits("GoodCACRL.crl")]
    assert len(pkits_validate("ValidCertificatePathTest1EE.crt", crls=crls)) == 3


@pytest.mark.parametrize(
    "name",
    [
        "InvalidCASignatureTest2EE.crt",
        "InvalidEESignatureTest3EE.crt",
        "InvalidEEnotAfterDateTest6EE.crt",
    ],
)
def test_pkits_invalid(name):
    with pytest.raises(ValueError):
        pkits_validate(name)


def test_pkits_revoked():
    crls = [pkits("TrustAnchorRootCRL.crl"), pkits("GoodCACRL.crl")]
    assert pkits_validate("InvalidRevokedEETest3EE.crt")
    with pytest.raises(PathValidationError, match="CertRevoked") as revoked:
        pkits_validate("InvalidRevokedEETest3EE.crt", crls=crls)
    assert revoked.value.reason == "certificate_revoked"


def test_built_chain(signer):
    root_key, algorithm = signer
    root = self_signed(root_key, algorithm)
    ca_key = ECDSA.P384.generate()
    ca = X.build_certificate(
        ca_key.public_key(),
        root_key,
        subject="CN=Intermediate",
        issuer=root,
        serial_number=2,
        not_valid_before=NOW,
        not_valid_after=LATER,
        ca=True,
        path_length=0,
        algorithm=algorithm,
    )
    leaf_key = ED25519.ED25519.generate()
    leaf = X.build_certificate(
        leaf_key.public_key(),
        ca_key,
        subject="CN=leaf",
        issuer=ca,
        serial_number=3,
        not_valid_before=NOW,
        not_valid_after=LATER,
        dns_names=["leaf.example"],
    )
    time = dt.datetime(2030, 1, 1, tzinfo=dt.UTC)
    common = {"trust_anchors": [root], "intermediates": [ca], "time": time}
    for usage in (WEBPKI.SERVER_AUTH, WEBPKI.CLIENT_AUTH):
        assert usage.validate(leaf, server_name="leaf.example", **common) == [
            leaf,
            ca,
            root,
        ]
    for kwargs in (
        {"server_name": "other.example"},
        {"intermediates": []},
        {"time": dt.datetime(2040, 1, 1, tzinfo=dt.UTC)},
        {"trust_anchors": [self_signed(ED25519.ED25519.generate())]},
    ):
        with pytest.raises(ValueError):
            WEBPKI.SERVER_AUTH.validate(leaf, **(common | kwargs))
    root_crl = X.build_crl(
        root,
        root_key,
        crl_number=1,
        this_update=NOW,
        next_update=LATER,
        algorithm=algorithm,
    )
    revoked = X.build_crl(
        ca, ca_key, crl_number=1, this_update=NOW, next_update=LATER, revoked=[(3, NOW)]
    )
    with pytest.raises(ValueError, match="CertRevoked"):
        WEBPKI.SERVER_AUTH.validate(leaf, crls=[root_crl, revoked], **common)
    expired = X.build_crl(ca, ca_key, crl_number=2, this_update=NOW, next_update=time)
    with pytest.raises(PathValidationError, match="CrlExpired") as failure:
        WEBPKI.SERVER_AUTH.validate(leaf, crls=[root_crl, expired], **common)
    assert failure.value.reason == "crl_expired"
    with pytest.raises(PathValidationError) as failure:
        WEBPKI.SERVER_AUTH.validate(leaf, server_name="other.example", **common)
    assert failure.value.reason == "name_mismatch"
    with pytest.raises(ValueError):
        WEBPKI.SERVER_AUTH.validate(leaf, server_name="not a name", **common)
    with pytest.raises(TypeError):
        WEBPKI.SERVER_AUTH.validate(leaf.to_der(), **common)
