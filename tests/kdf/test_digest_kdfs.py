import hashlib
import json
from pathlib import Path

import pytest
from oxcrypto.kdf.ansi_x963_kdf import ANSI_X963_KDF
from oxcrypto.kdf.one_step_kdf import ONE_STEP_KDF

DATA = Path(__file__).parents[1] / "data" / "kdf"
KDFS = {
    ANSI_X963_KDF: ("shared_info", lambda z, i, c: z + c + i),
    ONE_STEP_KDF: ("other_info", lambda z, i, c: c + z + i),
}


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def reference(kdf, name, secret, info, length):
    """Hash-based KDF with a 32-bit big-endian counter starting at 1."""
    order = KDFS[kdf][1]
    output, counter = b"", 1
    while len(output) < length:
        message = order(secret, info, counter.to_bytes(4, "big"))
        output += hashlib.new(name, message).digest()
        counter += 1
    return output[:length]


# https://github.com/usnistgov/ACVP-Server (kdf-components-ansix9.63-1.0)
@pytest.mark.parametrize(
    "vector",
    load("ansi_x963_kdf_acvp.json"),
    ids=lambda vector: f"{vector['variant']}-{vector['tc_id']}",
)
def test_ansi_x963_kdf_acvp(vector):
    expected = bytes.fromhex(vector["key_data"])
    actual = getattr(ANSI_X963_KDF, vector["variant"]).derive(
        bytes.fromhex(vector["secret"]),
        shared_info=bytes.fromhex(vector["shared_info"]),
        length=len(expected),
    )
    assert actual == expected


# https://github.com/usnistgov/ACVP-Server (KDA-OneStep-Sp800-56Cr2)
@pytest.mark.parametrize(
    "vector",
    load("one_step_kdf_acvp.json"),
    ids=lambda vector: f"{vector['variant']}-{vector['tc_id']}",
)
def test_one_step_kdf_acvp(vector):
    expected = bytes.fromhex(vector["dkm"])
    actual = getattr(ONE_STEP_KDF, vector["variant"]).derive(
        bytes.fromhex(vector["secret"]),
        other_info=bytes.fromhex(vector["other_info"]),
        length=len(expected),
    )
    assert actual == expected


@pytest.mark.parametrize("kdf", KDFS, ids=lambda kdf: kdf.__name__)
@pytest.mark.parametrize(
    "variant", [name for name in dir(ANSI_X963_KDF) if name.isupper()]
)
@pytest.mark.parametrize("length", [1, 64, 129])
def test_matches_hashlib(kdf, variant, length):
    keyword = KDFS[kdf][0]
    expected = reference(kdf, variant.lower(), b"secret", b"info", length)
    actual = getattr(kdf, variant).derive(
        b"secret", **{keyword: b"info"}, length=length
    )
    assert actual == expected
    assert getattr(kdf, variant).derive(b"secret", length=length) == reference(
        kdf, variant.lower(), b"secret", b"", length
    )


@pytest.mark.parametrize("kdf", KDFS, ids=lambda kdf: kdf.__name__)
def test_invalid_parameters(kdf):
    keyword = KDFS[kdf][0]
    # 32 * (2**32 - 1) bytes is the first length the standards reject for SHA-256.
    for length in (-1, 0, 32 * (2**32 - 1), 2**64, 2**128):
        with pytest.raises(ValueError, match="length"):
            kdf.SHA256.derive(b"secret", length=length)
    with pytest.raises(ValueError):
        kdf.SHA256.derive(b"", length=16)
    with pytest.raises(TypeError):
        kdf.SHA256.derive(b"secret", b"info", 16)
    with pytest.raises(TypeError):
        kdf.SHA256.derive("secret", length=16)
    with pytest.raises(TypeError):
        kdf.SHA256.derive(b"secret", **{keyword: "info"}, length=16)
    with pytest.raises(TypeError):
        kdf.SHA256.derive(b"secret")
