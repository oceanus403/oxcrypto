import base64
import copy
import json
import pickle
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from oxcrypto import InvalidTag
from oxcrypto.signature.dsa import DSAPrivateKey, DSAPublicKey
from oxcrypto.signature.ecdsa import ECDSA, ECDSAPrivateKey, ECDSAPublicKey
from oxcrypto.signature.ed25519 import ED25519, Ed25519PrivateKey, Ed25519PublicKey
from oxcrypto.signature.rsa import RSA, RSAPrivateKey, RSAPublicKey
from oxcrypto.ssh.openssh import OPENSSH, AuthorizedKey, Certificate, KnownHost

# Keys, certificates and signatures generated with OpenSSH 8.9p1 ssh-keygen.
DATA = json.loads(
    (Path(__file__).parents[1] / "data" / "ssh" / "openssh.json").read_text()
)
KEYS = DATA["keys"]
TYPES = {
    "ed25519": (Ed25519PrivateKey, Ed25519PublicKey),
    "ecdsa": (ECDSAPrivateKey, ECDSAPublicKey),
    "ecdsa384": (ECDSAPrivateKey, ECDSAPublicKey),
    "ecdsa521": (ECDSAPrivateKey, ECDSAPublicKey),
    "rsa": (RSAPrivateKey, RSAPublicKey),
    "dsa": (DSAPrivateKey, DSAPublicKey),
}
O = OPENSSH.OPENSSH
SSH_KEYGEN = shutil.which("ssh-keygen")


def string(data):
    return struct.pack(">I", len(data)) + data


def blob(line):
    return base64.b64decode(line.split()[1])


@pytest.mark.parametrize("name", KEYS)
def test_vectors(name):
    vector = KEYS[name]
    private_type, public_type = TYPES[name]
    private = O.load_private_key(vector["private"].encode())
    public = O.load_public_key(vector["public"].encode())
    assert type(private) is private_type
    assert type(public) is public_type
    assert private.public_key() == public
    assert O.fingerprint(public) == vector["fingerprint"]
    comment = vector["public"].split()[2]
    assert O.encode_public_key(public, comment=comment).decode() == vector["public"]
    encoded = O.encode_private_key(private, comment=comment)
    assert encoded.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----\n")
    assert O.load_private_key(encoded) == private


@pytest.mark.parametrize("vector", DATA["encrypted"], ids=lambda v: v["public"][:7])
def test_encrypted_vectors(vector):
    data = vector["private"].encode()
    password = vector["password"].encode()
    private = O.load_private_key(data, password=password)
    assert private.public_key() == O.load_public_key(vector["public"].encode())
    with pytest.raises(InvalidTag):
        O.load_private_key(data, password=b"wrong")
    with pytest.raises(ValueError, match="encrypted"):
        O.load_private_key(data)


def test_encrypt_round_trip():
    private = ED25519.ED25519.generate()
    encoded = O.encode_private_key(private, password=b"pw", comment="me")
    assert O.load_private_key(encoded, password=b"pw") == private
    with pytest.raises(InvalidTag):
        O.load_private_key(encoded, password=b"pW")
    with pytest.raises(ValueError, match="not encrypted"):
        O.load_private_key(O.encode_private_key(private), password=b"pw")
    with pytest.raises(ValueError, match="empty"):
        O.encode_private_key(private, password=b"")


def crafted(rounds):
    public = blob(KEYS["ed25519"]["public"])
    kdf = string(bytes(16)) + struct.pack(">I", rounds)
    body = (
        b"openssh-key-v1\x00"
        + string(b"aes256-ctr")
        + string(b"bcrypt")
        + string(kdf)
        + struct.pack(">I", 1)
        + string(public)
        + string(bytes(144))
    )
    b64 = base64.b64encode(body)
    lines = b"".join(b64[i : i + 70] + b"\n" for i in range(0, len(b64), 70))
    return (
        b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + lines
        + b"-----END OPENSSH PRIVATE KEY-----\n"
    )


def test_kdf_rounds_bounded():
    for rounds in (1025, 2**32 - 1):
        with pytest.raises(ValueError, match="at most 1024"):
            O.load_private_key(crafted(rounds), password=b"pw")
    for rounds in (1, 1024):
        with pytest.raises(InvalidTag):
            O.load_private_key(crafted(rounds), password=b"pw")


@pytest.mark.parametrize(
    "generate",
    [
        ED25519.ED25519.generate,
        ECDSA.P256.generate,
        ECDSA.P384.generate,
        ECDSA.P521.generate,
        lambda: RSA.PKCS1V15_SHA256.generate(bits=2048),
    ],
)
def test_existing_keys_round_trip(generate):
    private = generate()
    public = private.public_key()
    assert O.load_private_key(O.encode_private_key(private)) == private
    assert O.load_public_key(O.encode_public_key(public)) == public


def test_unsupported_keys():
    with pytest.raises(ValueError, match="P-256, P-384 and P-521"):
        O.encode_private_key(ECDSA.SECP256K1.generate())
    with pytest.raises(ValueError, match="ED25519PH"):
        O.encode_public_key(ED25519.ED25519PH.generate().public_key())
    with pytest.raises(TypeError):
        O.encode_private_key(ED25519.ED25519.generate().public_key())
    with pytest.raises(TypeError):
        O.encode_public_key(b"ssh-ed25519")
    with pytest.raises(ValueError):
        O.load_public_key(b"ssh-ed25519 AAAA")
    with pytest.raises(ValueError):
        O.load_private_key(b"-----BEGIN OPENSSH PRIVATE KEY-----\n")
    sk = (
        "sk-ssh-ed25519@openssh.com "
        + base64.b64encode(
            string(b"sk-ssh-ed25519@openssh.com") + string(bytes(32)) + string(b"ssh:")
        ).decode()
    )
    with pytest.raises(ValueError, match="unsupported"):
        O.load_public_key(sk.encode())


def test_mismatched_private_key():
    pem = KEYS["ed25519"]["private"].encode()
    body = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
    other = blob(DATA["ca"]["public"])
    tampered = body.replace(blob(KEYS["ed25519"]["public"])[-32:], other[-32:], 1)
    b64 = base64.b64encode(tampered)
    pem = (
        b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + b"".join(b64[i : i + 70] + b"\n" for i in range(0, len(b64), 70))
        + b"-----END OPENSSH PRIVATE KEY-----\n"
    )
    with pytest.raises(ValueError):
        O.load_private_key(pem)


def test_private_key_contract():
    private = O.load_private_key(KEYS["ed25519"]["private"].encode())
    assert "PRIVATE" not in repr(private)
    for operation in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            operation(private)


def test_authorized_keys():
    data = (
        "# comment\n\n"
        + KEYS["ed25519"]["public"]
        + "\n"
        + 'no-pty,command="/bin/true,x" '
        + KEYS["rsa"]["public"]
        + "\n"
    ).encode()
    first, second = O.load_authorized_keys(data)
    assert isinstance(first, AuthorizedKey)
    assert first.options == []
    assert first.algorithm == "ssh-ed25519"
    assert first.comment == "ed25519@example"
    assert first.public_key() == O.load_public_key(KEYS["ed25519"]["public"].encode())
    assert second.options == ["no-pty", 'command="/bin/true,x"']
    assert second.algorithm == "ssh-rsa"
    # ssh-key 0.7 rejects quoted option values that contain spaces.
    with pytest.raises(ValueError):
        O.load_authorized_keys(
            b'command="echo hi" ' + KEYS["ed25519"]["public"].encode()
        )
    with pytest.raises(ValueError):
        O.load_authorized_keys(b"ssh-ed25519 !!!\n")


def test_known_hosts():
    plain, authority, hashed = O.load_known_hosts(DATA["known_hosts"].encode())
    assert isinstance(plain, KnownHost)
    assert plain.marker is None
    assert plain.hosts == ["example.com", "192.0.2.1"]
    assert plain.hashed_host is None
    assert plain.public_key() == O.load_public_key(KEYS["ed25519"]["public"].encode())
    assert authority.marker == "@cert-authority"
    assert authority.hosts == ["*.example"]
    assert hashed.hosts == []
    salt, digest = hashed.hashed_host
    assert len(salt) == len(digest) == 20
    assert hashed.algorithm == "ecdsa-sha2-nistp256"
    with pytest.raises(ValueError):
        O.load_known_hosts(b"@bogus host " + KEYS["ed25519"]["public"].encode())


@pytest.mark.parametrize("vector", DATA["certificates"], ids=lambda v: v["key"])
def test_certificate_vectors(vector):
    certificate = O.load_certificate(vector["certificate"].encode())
    ca = O.load_public_key(DATA["ca"]["public"].encode())
    assert isinstance(certificate, Certificate)
    assert certificate.cert_type == vector["cert_type"]
    assert certificate.serial == vector["serial"]
    assert certificate.key_id == vector["key_id"]
    assert certificate.principals == vector["principals"]
    assert certificate.critical_options == vector["critical_options"]
    assert certificate.valid_after == 1704067200
    assert certificate.valid_before == 2019686400
    assert certificate.public_key() == O.load_public_key(
        KEYS[vector["key"]]["public"].encode()
    )
    assert certificate.signature_key() == ca
    assert certificate.verify(ca, timestamp=1704067200) is True
    assert certificate.verify(ca, timestamp=1704067199) is False
    assert certificate.verify(ca, timestamp=2019686400) is False
    assert certificate.verify(ED25519.ED25519.generate().public_key()) is False
    assert certificate.to_bytes().decode() == vector["certificate"]
    assert O.load_certificate(certificate.to_bytes()) == certificate


def test_sign_certificate():
    ca = O.load_private_key(DATA["ca"]["private"].encode())
    for ca_key in (ca, ECDSA.P384.generate(), RSA.PKCS1V15_SHA256.generate(bits=2048)):
        subject = ECDSA.P256.generate().public_key()
        certificate = O.sign_certificate(
            ca_key,
            subject,
            principals=["alice"],
            valid_after=0,
            valid_before=2**64 - 1,
            serial=7,
            key_id="alice",
            extensions={"permit-pty": ""},
            comment="c",
        )
        assert certificate.public_key() == subject
        assert certificate.signature_key() == ca_key.public_key()
        assert certificate.extensions == {"permit-pty": ""}
        assert certificate.verify(ca_key.public_key()) is True
        assert len(certificate.nonce) == 32
    bad = {"principals": ["a"], "valid_after": 0, "valid_before": 1}
    with pytest.raises(ValueError, match="principals"):
        O.sign_certificate(ca, subject, **{**bad, "principals": []})
    with pytest.raises(ValueError, match="cert_type"):
        O.sign_certificate(ca, subject, cert_type="server", **bad)
    with pytest.raises(ValueError):
        O.sign_certificate(ca, subject, principals=["a"], valid_after=2, valid_before=1)
    with pytest.raises(TypeError):
        O.sign_certificate(ca, subject, principals="a", valid_after=0, valid_before=1)
    dsa = O.load_private_key(KEYS["dsa"]["private"].encode())
    with pytest.raises(ValueError, match="DSA"):
        O.sign_certificate(dsa, subject, **bad)


@pytest.mark.skipif(SSH_KEYGEN is None, reason="ssh-keygen not installed")
def test_ssh_keygen_reads_encoded_keys(tmp_path):
    private = ECDSA.P384.generate()
    path = tmp_path / "key"
    path.write_bytes(O.encode_private_key(private, password=b"pw"))
    if sys.platform == "win32":
        account = subprocess.check_output(["whoami"], text=True).strip()
        subprocess.run(
            ["icacls", path, "/inheritance:r", "/grant:r", f"{account}:(F)"],
            check=True,
            capture_output=True,
        )
    else:
        path.chmod(0o600)
    out = subprocess.run(
        [SSH_KEYGEN, "-y", "-P", "pw", "-f", path],
        check=True,
        capture_output=True,
    ).stdout
    assert O.load_public_key(out) == private.public_key()
    ca = ED25519.ED25519.generate()
    certificate = O.sign_certificate(
        ca, private.public_key(), principals=["a"], valid_after=0, valid_before=2**63
    )
    path.write_bytes(certificate.to_bytes())
    listing = subprocess.run(
        [SSH_KEYGEN, "-L", "-f", path], check=True, capture_output=True, text=True
    ).stdout
    assert O.fingerprint(ca.public_key()) in listing
