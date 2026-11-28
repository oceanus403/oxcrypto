import json
import shutil
import subprocess
from pathlib import Path

import pytest
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed25519 import ED25519
from oxcrypto.signature.rsa import RSA
from oxcrypto.ssh.openssh import OPENSSH
from oxcrypto.ssh.sshsig import SSHSIG

# Signatures made with OpenSSH 8.9p1 `ssh-keygen -Y sign` (SHA-512).
DATA = json.loads(
    (Path(__file__).parents[1] / "data" / "ssh" / "openssh.json").read_text()
)
SIGS = DATA["sshsig"]
MESSAGE = SIGS["message"].encode()
O = OPENSSH.OPENSSH
SSH_KEYGEN = shutil.which("ssh-keygen")


def public(name):
    return O.load_public_key(DATA["keys"][name]["public"].encode())


@pytest.mark.parametrize("name", SIGS["signatures"])
def test_vectors(name):
    signature = SIGS["signatures"][name].encode()
    key = public(name)
    assert (
        SSHSIG.SHA512.verify(signature, MESSAGE, public_key=key, namespace="file")
        is True
    )
    assert (
        SSHSIG.SHA256.verify(signature, MESSAGE, public_key=key, namespace="file")
        is False
    )
    assert (
        SSHSIG.SHA512.verify(signature, MESSAGE, public_key=key, namespace="git")
        is False
    )
    assert (
        SSHSIG.SHA512.verify(
            signature, MESSAGE + b"x", public_key=key, namespace="file"
        )
        is False
    )
    assert (
        SSHSIG.SHA512.verify(
            signature, MESSAGE, public_key=public("ecdsa384"), namespace="file"
        )
        is False
    )
    assert (
        SSHSIG.SHA512.verify(signature[:-40], MESSAGE, public_key=key, namespace="file")
        is False
    )


@pytest.mark.parametrize("variant", [SSHSIG.SHA256, SSHSIG.SHA512])
@pytest.mark.parametrize(
    "generate",
    [
        ED25519.ED25519.generate,
        ECDSA.P256.generate,
        ECDSA.P521.generate,
        lambda: RSA.PKCS1V15_SHA256.generate(bits=2048),
    ],
)
def test_round_trip(variant, generate):
    private = generate()
    signature = variant.sign(b"data", private_key=private, namespace="file")
    assert signature.startswith(b"-----BEGIN SSH SIGNATURE-----\n")
    assert variant.verify(
        signature, b"data", public_key=private.public_key(), namespace="file"
    )
    assert not variant.verify(
        signature, b"datA", public_key=private.public_key(), namespace="file"
    )


def test_errors():
    private = ED25519.ED25519.generate()
    with pytest.raises(ValueError, match="namespace"):
        SSHSIG.SHA512.sign(b"m", private_key=private, namespace="")
    with pytest.raises(ValueError, match="namespace"):
        SSHSIG.SHA512.verify(b"", b"m", public_key=private.public_key(), namespace="")
    with pytest.raises(TypeError):
        SSHSIG.SHA512.sign(b"m", private_key=private.public_key(), namespace="file")
    with pytest.raises(TypeError):
        SSHSIG.SHA512.verify(b"", b"m", public_key=private, namespace="file")
    with pytest.raises(ValueError, match="ED25519PH"):
        SSHSIG.SHA512.sign(
            b"m", private_key=ED25519.ED25519PH.generate(), namespace="file"
        )
    dsa = O.load_private_key(DATA["keys"]["dsa"]["private"].encode())
    with pytest.raises(ValueError, match="DSA"):
        SSHSIG.SHA512.sign(b"m", private_key=dsa, namespace="file")


@pytest.mark.skipif(SSH_KEYGEN is None, reason="ssh-keygen not installed")
@pytest.mark.parametrize(
    "generate",
    [
        ED25519.ED25519.generate,
        ECDSA.P384.generate,
        lambda: RSA.PKCS1V15_SHA256.generate(bits=2048),
    ],
)
def test_ssh_keygen_verifies(tmp_path, generate):
    private = generate()
    signers = tmp_path / "allowed_signers"
    signers.write_bytes(b"me " + O.encode_public_key(private.public_key()) + b"\n")
    sig = tmp_path / "sig"
    sig.write_bytes(SSHSIG.SHA512.sign(b"data", private_key=private, namespace="file"))
    subprocess.run(
        [
            SSH_KEYGEN,
            "-Y",
            "verify",
            "-f",
            signers,
            "-I",
            "me",
            "-n",
            "file",
            "-s",
            sig,
        ],
        input=b"data",
        check=True,
        capture_output=True,
    )
