import base64
import unittest

from oxcrypto.exchange.bign import BIGN
from oxcrypto.exchange.ecdh import ECDH
from oxcrypto.exchange.x448 import X448
from oxcrypto.exchange.x25519 import X25519
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.ed448 import ED448
from oxcrypto.signature.ed25519 import ED25519

# Hand-built RFC 8018 EncryptedPrivateKeyInfo documents with a dummy ciphertext:
# the KDF parameters must be rejected before any key derivation runs.
PBES2 = bytes.fromhex("06092a864886f70d01050d")
PBKDF2 = bytes.fromhex("06092a864886f70d01050c")
SCRYPT = bytes.fromhex("06092b06010401da47040b")
HMAC_SHA256 = bytes.fromhex("06082a864886f70d02090500")
AES_256_CBC = bytes.fromhex("060960864801650304012a")


def tlv(tag, body):
    n = len(body)
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return (
        bytes([tag])
        + (bytes([n]) if n < 128 else bytes([0x80 | len(size)]) + size)
        + body
    )


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def integer(n):
    return tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def octets(data):
    return tlv(0x04, data)


def document(kdf):
    cipher = seq(AES_256_CBC, octets(bytes(16)))
    return seq(seq(PBES2, seq(kdf, cipher)), octets(bytes(48)))


def scrypt(n, r=8, p=1):
    return seq(SCRYPT, seq(octets(bytes(16)), integer(n), integer(r), integer(p)))


def pbkdf2(iterations):
    return seq(PBKDF2, seq(octets(bytes(16)), integer(iterations), seq(HMAC_SHA256)))


def pem(der):
    b64 = base64.b64encode(der)
    body = b"".join(b64[i : i + 64] + b"\n" for i in range(0, len(b64), 64))
    return (
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
        + body
        + b"-----END ENCRYPTED PRIVATE KEY-----\n"
    )


LOADERS = {
    "ECDSA.load_private_key_der": lambda d: ECDSA.P256.load_private_key_der(
        d, password=b"pw"
    ),
    "ECDSA.load_private_key_pem": lambda d: ECDSA.P256.load_private_key_pem(
        pem(d), password=b"pw"
    ),
    "ECDH.load_private_key_der": lambda d: ECDH.P256.load_private_key_der(
        d, password=b"pw"
    ),
    "BIGN.load_private_key_der": lambda d: BIGN.P256.load_private_key_der(
        d, password=b"pw"
    ),
    "BIGN.load_private_key_pem": lambda d: BIGN.P256.load_private_key_pem(
        pem(d), password=b"pw"
    ),
    "ED25519.load_private_der": lambda d: ED25519.ED25519.load_private_der(
        d, password=b"pw"
    ),
    "ED25519.load_private_pem": lambda d: ED25519.ED25519.load_private_pem(
        pem(d), password=b"pw"
    ),
    "ED448.load_private_der": lambda d: ED448.ED448.load_private_der(d, password=b"pw"),
    "X25519.load_private_der": lambda d: X25519.X25519.load_private_der(
        d, password=b"pw"
    ),
    "X448.load_private_pem": lambda d: X448.X448.load_private_pem(
        pem(d), password=b"pw"
    ),
}


class PBES2LimitTests(unittest.TestCase):
    def test_rejected_before_key_derivation(self):
        cases = {
            "scrypt N=0": (scrypt(0), "scrypt"),
            "scrypt N=1": (scrypt(1), "scrypt"),
            "scrypt N=3": (scrypt(3), "scrypt"),
            "scrypt N=2**21": (scrypt(2**21), "scrypt"),
            "scrypt N=2**63": (scrypt(2**63), "scrypt"),
            "scrypt r*p=2**30": (scrypt(2, 2**15, 2**15), "scrypt"),
            "scrypt 128*r*N=2**31": (scrypt(2**10, 2**14), "scrypt"),
            "scrypt 128*r*p=2**36": (scrypt(2, 2**14, 2**15), "scrypt"),
            "PBKDF2 10000001": (pbkdf2(10_000_001), "PBKDF2"),
            "PBKDF2 2**32-1": (pbkdf2(2**32 - 1), "PBKDF2"),
        }
        for name, load in LOADERS.items():
            for case, (der, message) in cases.items():
                with (
                    self.subTest(loader=name, case=case),
                    self.assertRaisesRegex(ValueError, message),
                ):
                    load(document(der))

    def test_bounds_accepted(self):
        # In-bound parameters reach decryption, which fails on the dummy ciphertext.
        for name, load in LOADERS.items():
            for kdf in (scrypt(2, 1, 1), pbkdf2(1)):
                with (
                    self.subTest(loader=name, kdf=kdf.hex()),
                    self.assertRaises(ValueError) as error,
                ):
                    load(document(kdf))
                self.assertNotRegex(str(error.exception), "scrypt|PBKDF2")


if __name__ == "__main__":
    unittest.main()
