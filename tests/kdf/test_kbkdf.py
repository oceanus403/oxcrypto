import hmac
import json
from pathlib import Path

import pytest
from oxcrypto.kdf.kbkdf import KBKDF

DATA = Path(__file__).parents[1] / "data" / "kdf"
VECTORS = json.loads((DATA / "kbkdf_nist.json").read_text(encoding="utf-8"))
LENGTHS = (16, 24, 32, 48, 64)
HMACS = {
    "HMAC_SHA1": ("sha1", 20),
    "HMAC_SHA224": ("sha224", 28),
    "HMAC_SHA256": ("sha256", 32),
    "HMAC_SHA384": ("sha384", 48),
    "HMAC_SHA512": ("sha512", 64),
    "HMAC_SHA512_224": ("sha512_224", 28),
    "HMAC_SHA512_256": ("sha512_256", 32),
    "HMAC_SHA3_224": ("sha3_224", 28),
    "HMAC_SHA3_256": ("sha3_256", 32),
    "HMAC_SHA3_384": ("sha3_384", 48),
    "HMAC_SHA3_512": ("sha3_512", 64),
}
CMACS = {"CMAC_AES128": 16, "CMAC_AES192": 24, "CMAC_AES256": 32}
MODES = ("counter", "feedback", "double_pipeline")


def reference(
    name, mode, key, fixed, length, *, iv=b"", counter_bits=32, use_counter=True
):
    """SP 800-108 with the counter after the iteration data and before the fixed input."""

    def prf(data):
        return hmac.digest(key, data, name)

    output, chain, a = b"", iv, fixed
    i = 1
    while len(output) < length:
        counter = i.to_bytes(counter_bits // 8, "big") if use_counter else b""
        if mode == "counter":
            chain = prf(counter + fixed)
        elif mode == "feedback":
            chain = prf(chain + counter + fixed)
        else:
            a = prf(a)
            chain = prf(a + counter + fixed)
        output += chain
        i += 1
    return output[:length]


def fixed_input(label, context, length, *, use_l=True, use_separator=True):
    separator = b"\x00" if use_separator else b""
    encoded_length = (length * 8).to_bytes(4, "big") if use_l else b""
    return label + separator + context + encoded_length


# NIST CAVP SP 800-108 (KBKDF) response files and ACVP-Server KDF-1.0.
@pytest.mark.parametrize(
    "vector",
    VECTORS,
    ids=lambda v: (
        f"{v['mode']}-{v['prf']}-{v['counter_bits']}-{len(v['ko']) // 2}-{v['count']}"
    ),
)
def test_nist_vectors(vector):
    """The fixed input is passed as the label with no separator and no L field."""
    kwargs = {}
    if vector["mode"] != "counter":
        kwargs["use_counter"] = vector["counter_bits"] is not None
    if vector["mode"] == "feedback" and vector["iv"]:
        kwargs["iv"] = bytes.fromhex(vector["iv"])
    expected = bytes.fromhex(vector["ko"])
    actual = getattr(getattr(KBKDF, vector["prf"]), vector["mode"]).derive(
        bytes.fromhex(vector["key"]),
        label=bytes.fromhex(vector["fixed"]),
        length=len(expected),
        counter_bits=vector["counter_bits"] or 32,
        use_l=False,
        use_separator=False,
        **kwargs,
    )
    assert actual == expected


def test_nist_vectors_cover_every_prf_and_mode():
    covered = {(v["prf"], v["mode"]) for v in VECTORS}
    for prf in (
        "HMAC_SHA1",
        "HMAC_SHA224",
        "HMAC_SHA256",
        "HMAC_SHA384",
        "HMAC_SHA512",
        *CMACS,
    ):
        for mode in MODES:
            assert (prf, mode) in covered
    assert {len(v["ko"]) // 2 for v in VECTORS} == {16, 32, 48, 64}


@pytest.mark.parametrize("prf", HMACS)
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("length", LENGTHS)
def test_hmac_matches_reference(prf, mode, length):
    name, size = HMACS[prf]
    key, label, context = b"k" * 40, b"label", b"context"
    fixed = fixed_input(label, context, length)
    algorithm = getattr(KBKDF, prf)
    kwargs = {"label": label, "context": context, "length": length}
    if mode == "feedback":
        iv = bytes(range(size))
        expected = reference(name, mode, key, fixed, length, iv=iv)
        assert algorithm.feedback.derive(key, iv=iv, **kwargs) == expected
        expected = reference(name, mode, key, fixed, length)
        assert algorithm.feedback.derive(key, **kwargs) == expected
    else:
        expected = reference(name, mode, key, fixed, length)
        assert getattr(algorithm, mode).derive(key, **kwargs) == expected


@pytest.mark.parametrize("counter_bits", [8, 16, 24, 32])
@pytest.mark.parametrize("mode", MODES)
def test_options_match_reference(counter_bits, mode):
    key, label, context, length = b"secret", b"label", b"context", 48
    algorithm = KBKDF.HMAC_SHA256
    for use_l in (True, False):
        for use_separator in (True, False):
            fixed = fixed_input(
                label, context, length, use_l=use_l, use_separator=use_separator
            )
            options = {
                "counter_bits": counter_bits,
                "use_l": use_l,
                "use_separator": use_separator,
            }
            kwargs = {"label": label, "context": context, "length": length, **options}
            expected = reference(
                "sha256", mode, key, fixed, length, counter_bits=counter_bits
            )
            assert getattr(algorithm, mode).derive(key, **kwargs) == expected
            if mode != "counter":
                expected = reference(
                    "sha256", mode, key, fixed, length, use_counter=False
                )
                assert (
                    getattr(algorithm, mode).derive(key, use_counter=False, **kwargs)
                    == expected
                )


@pytest.mark.parametrize("prf", CMACS)
@pytest.mark.parametrize("mode", MODES)
def test_cmac_lengths_share_prefix(prf, mode):
    """Without the L field, a shorter output is a prefix of a longer one."""
    derive = getattr(getattr(KBKDF, prf), mode).derive
    key = bytes(CMACS[prf])
    outputs = [
        derive(key, label=b"label", length=length, use_l=False) for length in LENGTHS
    ]
    for output, length in zip(outputs, LENGTHS, strict=True):
        assert len(output) == length
        assert outputs[-1].startswith(output)
    assert derive(key, label=b"label", length=24) != outputs[1]


@pytest.mark.parametrize("mode", MODES)
def test_length_validation(mode):
    derive = getattr(KBKDF.HMAC_SHA256, mode).derive
    for length in (0, 8, 20, 40, 65, 128, 2**64):
        with pytest.raises(ValueError, match="16, 24, 32, 48 or 64"):
            derive(b"key", length=length)
    for length in (-1, 2**128):
        with pytest.raises(ValueError, match="length"):
            derive(b"key", length=length)
    for counter_bits in (-8, 0, 12, 64, 2**128):
        with pytest.raises(ValueError, match="counter_bits"):
            derive(b"key", length=32, counter_bits=counter_bits)


def test_key_and_iv_validation():
    for prf, size in CMACS.items():
        for key in (b"", bytes(size - 1), bytes(size + 1)):
            with pytest.raises(ValueError, match=f"key must be {size} bytes"):
                getattr(KBKDF, prf).counter.derive(key, length=16)
    assert len(KBKDF.HMAC_SHA256.counter.derive(b"", length=16)) == 16
    for iv in (b"", bytes(31), bytes(33)):
        with pytest.raises(ValueError, match="iv must be 32 bytes"):
            KBKDF.HMAC_SHA256.feedback.derive(b"key", length=32, iv=iv)
    with pytest.raises(ValueError, match="iv must be 16 bytes"):
        KBKDF.CMAC_AES128.feedback.derive(bytes(16), length=32, iv=bytes(32))


def test_argument_types():
    with pytest.raises(TypeError):
        KBKDF.HMAC_SHA256.counter.derive(b"key")
    with pytest.raises(TypeError):
        KBKDF.HMAC_SHA256.counter.derive(b"key", b"label", length=32)
    with pytest.raises(TypeError):
        KBKDF.HMAC_SHA256.counter.derive("key", length=32)
    with pytest.raises(TypeError):
        KBKDF.HMAC_SHA256.counter.derive(b"key", length=32.0)
    with pytest.raises(TypeError):
        KBKDF.HMAC_SHA256.counter.derive(b"key", length=32, use_counter=False)
    with pytest.raises(TypeError):
        KBKDF.HMAC_SHA256.double_pipeline.derive(b"key", length=32, iv=bytes(32))
    with pytest.raises(TypeError):
        KBKDF.HMAC_SHA256.feedback.derive(b"key", length=32, iv="iv")


def test_selectors():
    assert KBKDF.HMAC_SHA256 == KBKDF.HMAC_SHA256
    assert KBKDF.HMAC_SHA256 != KBKDF.HMAC_SHA3_256
    names = {name for name in dir(KBKDF) if name.isupper()}
    assert names == set(HMACS) | set(CMACS)
