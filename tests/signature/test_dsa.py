import base64
import copy
import hashlib
import json
import pickle
from pathlib import Path

import pytest
from oxcrypto.hash.sha1 import SHA1
from oxcrypto.hash.sha2 import SHA2
from oxcrypto.hash.sha3 import SHA3
from oxcrypto.signature.dsa import DSA, DSAPrivateKey, DSAPublicKey

# Vectors: Wycheproof (C2SP/wycheproof testvectors_v1) dsa_*_test.json, DER signatures;
# deterministic signing from RFC 6979 appendices A.2.1 and A.2.2 as transcribed in the
# RustCrypto dsa 0.7.0 tests/deterministic.rs.

DATA = json.loads(
    (Path(__file__).resolve().parents[1] / "data" / "signature" / "dsa.json").read_text(
        encoding="utf-8"
    )
)
HASHES = {
    "SHA1": hashlib.sha1,
    "SHA224": hashlib.sha224,
    "SHA256": hashlib.sha256,
    "SHA384": hashlib.sha384,
    "SHA512": hashlib.sha512,
    "SHA512_224": lambda data: hashlib.new("sha512_224", data),
    "SHA512_256": lambda data: hashlib.new("sha512_256", data),
    "SHA3_224": hashlib.sha3_224,
    "SHA3_256": hashlib.sha3_256,
    "SHA3_384": hashlib.sha3_384,
    "SHA3_512": hashlib.sha3_512,
}


def selector(name):
    family = SHA3 if name.startswith("SHA3_") else SHA1 if name == "SHA1" else SHA2
    return getattr(family, name)


@pytest.fixture(scope="module")
def key():
    return DSA.load_private_der(
        bytes.fromhex(DATA["sign"]["tests"][-1]["private_key_pkcs8_hex"])
    )


@pytest.mark.parametrize(
    "group", DATA["verify"], ids=lambda g: f"{g['variant']}-{g['source'][-30:]}"
)
def test_wycheproof_verify(group):
    algorithm = selector(group["variant"])
    public_key = DSA.load_public_der(bytes.fromhex(group["public_key_der_hex"]))
    for test in group["tests"]:
        message = bytes.fromhex(test["msg_hex"])
        signature = bytes.fromhex(test["sig_hex"])
        expected = test["result"] == "valid"
        assert public_key.verify(signature, message, hash=algorithm) is expected, test[
            "tc_id"
        ]
        prehash = HASHES[group["variant"]](message).digest()
        assert (
            public_key.verify(signature, prehash, hash=algorithm, prehashed=True)
            is expected
        )


@pytest.mark.parametrize("test", DATA["sign"]["tests"], ids=lambda t: t["variant"])
def test_rfc6979(test):
    algorithm = selector(test["variant"])
    private_key = DSA.load_private_der(bytes.fromhex(test["private_key_pkcs8_hex"]))
    message = bytes.fromhex(test["msg_hex"])
    signature = bytes.fromhex(test["sig_hex"])
    assert private_key.sign(message, hash=algorithm) == signature
    prehash = HASHES[test["variant"]](message).digest()
    assert private_key.sign(prehash, hash=algorithm, prehashed=True) == signature
    assert private_key.public_key().verify(signature, message, hash=algorithm)


@pytest.mark.parametrize("variant", list(HASHES))
def test_round_trip(key, variant):
    algorithm = selector(variant)
    public_key = key.public_key()
    signature = key.sign(b"message", hash=algorithm)
    assert signature == key.sign(b"message", hash=algorithm)
    assert public_key.verify(signature, b"message", hash=algorithm)
    assert not public_key.verify(signature, b"other", hash=algorithm)
    assert not public_key.verify(b"", b"message", hash=algorithm)
    assert not public_key.verify(signature + b"\0", b"message", hash=algorithm)
    prehash = HASHES[variant](b"message").digest()
    assert key.sign(prehash, hash=algorithm, prehashed=True) == signature
    with pytest.raises(ValueError):
        key.sign(prehash[:-1], hash=algorithm, prehashed=True)
    with pytest.raises(ValueError):
        public_key.verify(signature, prehash + b"\0", hash=algorithm, prehashed=True)


def test_generate():
    key = DSA.generate(l=2048, n=224)
    signature = key.sign(b"message", hash=SHA2.SHA224)
    assert key.public_key().verify(signature, b"message", hash=SHA2.SHA224)
    for l, n in ((1024, 160), (2048, 160), (3072, 224), (4096, 256), (-1, 256)):
        with pytest.raises(ValueError):
            DSA.generate(l=l, n=n)
    with pytest.raises(TypeError):
        DSA.generate(l="2048")


def test_serialization(key):
    public_key = key.public_key()
    assert DSA.load_private_der(key.to_der()) == key
    assert DSA.load_private_pem(key.to_pem()) == key
    assert key.to_pem().startswith(b"-----BEGIN PRIVATE KEY-----\n")
    assert DSA.load_public_der(public_key.to_der()) == public_key
    assert DSA.load_public_pem(public_key.to_pem()) == public_key
    assert public_key.to_pem().startswith(b"-----BEGIN PUBLIC KEY-----\n")
    encrypted = key.to_pem(password=b"pw")
    assert encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
    assert DSA.load_private_pem(encrypted, password=b"pw") == key
    assert DSA.load_private_der(key.to_der(password=b"pw"), password=b"pw") == key
    with pytest.raises(ValueError):
        DSA.load_private_pem(encrypted, password=b"wrong")
    for bad in ("pkcs1", "sec1"):
        with pytest.raises(ValueError):
            key.to_der(format=bad)
        with pytest.raises(ValueError):
            DSA.load_private_der(key.to_der(), format=bad)
    with pytest.raises(ValueError):
        public_key.to_der(format="pkcs1")
    with pytest.raises(ValueError):
        DSA.load_public_der(key.to_der())
    with pytest.raises(ValueError):
        DSA.load_private_der(b"\x30\x00")


def tlv(tag, body):
    size = len(body)
    if size < 0x80:
        return bytes([tag, size]) + body
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


def contents(der):
    head = 2 + (der[1] & 0x7F if der[1] & 0x80 else 0)
    return der[head:]


def elements(der):
    """Split a DER SEQUENCE into its encoded elements."""
    body, out = contents(der), []
    while body:
        head = 2 + (body[1] & 0x7F if body[1] & 0x80 else 0)
        size = int.from_bytes(body[2:head], "big") if body[1] & 0x80 else body[1]
        out.append(body[: head + size])
        body = body[head + size :]
    return out


def test_rejects_narrow_public_value(key):
    algorithm, _ = elements(key.public_key().to_der())
    spki = tlv(0x30, algorithm + tlv(0x03, b"\0" + tlv(0x02, b"\x04")))
    with pytest.raises(ValueError):
        DSA.load_public_der(spki)


def test_rejects_mismatched_public_value(key):
    _, algorithm, private = elements(key.to_der())
    _, y = elements(key.public_key().to_der())
    g = elements(elements(algorithm)[1])[2]

    def pkcs8(public):
        public_key = tlv(0x81, b"\0" + public)
        return tlv(0x30, tlv(0x02, b"\x01") + algorithm + private + public_key)

    assert DSA.load_private_der(pkcs8(contents(y)[1:])) == key
    with pytest.raises(ValueError):
        DSA.load_private_der(pkcs8(g))


def integer(value):
    return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def test_narrow_generator(key):
    algorithm, _ = elements(key.public_key().to_der())
    oid, parameters = elements(algorithm)
    p, q, _ = (int.from_bytes(contents(v), "big") for v in elements(parameters))
    narrow = tlv(0x30, oid + tlv(0x30, integer(p) + integer(q) + integer(4)))
    y = integer(pow(2, (p - 1) // q, p))
    public_key = DSA.load_public_der(tlv(0x30, narrow + tlv(0x03, b"\0" + y)))
    assert not public_key.verify(
        key.sign(b"m", hash=SHA2.SHA256), b"m", hash=SHA2.SHA256
    )
    _, _, private = elements(key.to_der())
    public = tlv(0x81, b"\0" + y)
    with pytest.raises(ValueError):
        DSA.load_private_der(tlv(0x30, integer(1) + narrow + private + public))


PBKDF2 = bytes.fromhex("06092a864886f70d01050c")
HMAC_SHA256 = bytes.fromhex("300c06082a864886f70d02090500")


def with_kdf(encrypted, kdf):
    """Replace the PBES2 key derivation function of an encrypted PKCS#8 key."""
    algorithm, data = elements(encrypted)
    pbes2, parameters = elements(algorithm)
    _, scheme = elements(parameters)
    return tlv(0x30, tlv(0x30, pbes2 + tlv(0x30, kdf + scheme)) + data)


def scrypt(encrypted, n, r, p):
    algorithm, _ = elements(encrypted)
    kdf = elements(elements(algorithm)[1])[0]
    oid, parameters = elements(kdf)
    salt = elements(parameters)[0]
    body = salt + integer(n) + integer(r) + integer(p)
    return with_kdf(encrypted, tlv(0x30, oid + tlv(0x30, body)))


def pbkdf2(encrypted, iterations):
    body = tlv(0x04, b"salt" * 4) + integer(iterations) + HMAC_SHA256
    return with_kdf(encrypted, tlv(0x30, PBKDF2 + tlv(0x30, body)))


def test_encrypted_key_derivation_limits(key):
    encrypted = key.to_der(password=b"pw")
    algorithm, _ = elements(encrypted)
    kdf = elements(elements(algorithm)[1])[0]
    _, n, r, p = (
        int.from_bytes(contents(v), "big") for v in elements(elements(kdf)[1])
    )
    assert DSA.load_private_der(scrypt(encrypted, n, r, p), password=b"pw") == key
    for n, r, p in (
        (0, 8, 1),
        (1, 8, 1),
        (3, 8, 1),
        (2**21, 8, 1),
        (2, 2**15, 2**15),
        (2**20, 9, 1),
        (2**14, 2**10, 1),
    ):
        with pytest.raises(ValueError, match="scrypt N must be"):
            DSA.load_private_der(scrypt(encrypted, n, r, p), password=b"pw")
    with pytest.raises(ValueError, match="PBKDF2 iteration count"):
        DSA.load_private_der(pbkdf2(encrypted, 10_000_001), password=b"pw")
    with pytest.raises(ValueError, match="decryption|crypto|PKCS"):
        DSA.load_private_der(pbkdf2(encrypted, 1000), password=b"pw")
    body = base64.b64encode(scrypt(encrypted, 0, 8, 1))
    lines = b"\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    pem = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n%s\n-----END ENCRYPTED PRIVATE KEY-----\n"
    with pytest.raises(ValueError, match="scrypt N must be"):
        DSA.load_private_pem(pem % lines, password=b"pw")


def test_key_objects(key):
    public_key = key.public_key()
    assert isinstance(key, DSAPrivateKey)
    assert isinstance(public_key, DSAPublicKey)
    other = DSA.load_private_der(
        bytes.fromhex(DATA["sign"]["tests"][0]["private_key_pkcs8_hex"])
    )
    assert key != other
    assert public_key != other.public_key()
    with pytest.raises(TypeError):
        hash(key)
    for operation in (copy.copy, pickle.dumps):
        with pytest.raises(TypeError):
            operation(key)
    for bad in ("text", None):
        with pytest.raises(TypeError):
            key.sign(bad, hash=SHA2.SHA256)
    with pytest.raises(TypeError):
        key.sign(b"m", hash=public_key)
    assert SHA2.SHA256 != SHA2.SHA224
