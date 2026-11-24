import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto.hash.sha2 import SHA2
from oxcrypto.hash.sha3 import SHA3
from oxcrypto.signature.ecdsa import ECDSA, ECDSAPrivateKey, ECDSAPublicKey

# Vectors: C2SP Wycheproof testvectors_v1 (ecdsa_*_test.json, DER and P1363
# encodings; secp256k1 uses the Bitcoin low-S file), NIST CAVP FIPS 186-4
# SigVer.rsp, and RFC 6979 appendix A.2.5.

DATA = Path(__file__).resolve().parents[1] / "data" / "signature"
SIZES = {
    "P224": 28,
    "P256": 32,
    "P384": 48,
    "P521": 66,
    "SECP256K1": 32,
    "BRAINPOOL_P256R1": 32,
    "BRAINPOOL_P384R1": 48,
    "BRAINPOOL_P256T1": 32,
    "BRAINPOOL_P384T1": 48,
}
CURVES = [(getattr(ECDSA, name), size) for name, size in SIZES.items()]


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def verify(curve, public_key, signature, msg, hash, encoding):
    try:
        key = curve.public_key_from_bytes(public_key)
    except ValueError:
        return False
    return key.verify(signature, msg, hash=hash, encoding=encoding)


class ECDSATests(unittest.TestCase):
    def test_wycheproof(self):
        for group in load("ecdsa_wycheproof.json"):
            curve = getattr(ECDSA, group["curve"])
            hash = getattr(SHA2, group["hash"])
            public_key = bytes.fromhex(group["public_key"])
            for tc_id, msg, sig, result in group["tests"]:
                if result == "acceptable":
                    continue
                with self.subTest(file=group["file"], tc_id=tc_id):
                    self.assertEqual(
                        verify(
                            curve,
                            public_key,
                            bytes.fromhex(sig),
                            bytes.fromhex(msg),
                            hash,
                            group["encoding"],
                        ),
                        result == "valid",
                    )

    def test_cavp_sigver(self):
        for group in load("ecdsa_cavp_sigver.json"):
            curve = getattr(ECDSA, group["curve"])
            size = SIZES[group["curve"]]
            hash = getattr(SHA2, group["hash"])
            for index, test in enumerate(group["tests"]):
                with self.subTest(curve=curve, hash=hash, index=index):
                    public_key = b"\x04" + b"".join(
                        int(test[k], 16).to_bytes(size, "big") for k in ("Qx", "Qy")
                    )
                    signature = b"".join(
                        int(test[k], 16).to_bytes(size, "big") for k in ("R", "S")
                    )
                    self.assertEqual(
                        verify(
                            curve,
                            public_key,
                            signature,
                            bytes.fromhex(test["Msg"]),
                            hash,
                            "raw",
                        ),
                        test["Result"] == "P",
                    )

    def test_openssl_brainpool_t1(self):
        # Wycheproof and CAVP have no t1 vectors; these were generated with OpenSSL 3.0.2.
        for group in load("ecdsa_openssl_brainpool_t1.json"):
            curve = getattr(ECDSA, group["curve"])
            for index, test in enumerate(group["tests"]):
                with self.subTest(curve=curve, index=index):
                    key = curve.load_private_key_der(bytes.fromhex(test["private"]))
                    public = curve.load_public_key_der(bytes.fromhex(test["public"]))
                    self.assertEqual(key.public_key().to_der(), public.to_der())
                    hash = getattr(SHA2, test["hash"])
                    msg = bytes.fromhex(test["msg"])
                    signature = bytes.fromhex(test["sig"])
                    self.assertTrue(public.verify(signature, msg, hash=hash))
                    self.assertFalse(public.verify(signature, msg + b"x", hash=hash))

    def test_rfc6979(self):
        key = ECDSA.P256.private_key_from_bytes(
            bytes.fromhex(
                "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
            )
        )
        for msg, expected in [
            (
                b"sample",
                (
                    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
                    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
                ),
            ),
            (
                b"test",
                (
                    "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
                    "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
                ),
            ),
        ]:
            with self.subTest(msg=msg):
                signature = key.sign(msg, hash=SHA2.SHA256, encoding="raw")
                self.assertEqual(signature.hex(), expected)
                self.assertEqual(
                    key.sign(SHA2.SHA256.digest(msg), hash=SHA2.SHA256, prehashed=True),
                    key.sign(msg, hash=SHA2.SHA256),
                )

    def test_sign_verify(self):
        for curve, size in CURVES:
            for hash in (SHA2.SHA256, SHA2.SHA512, SHA3.SHA3_256):
                with self.subTest(curve=curve, hash=hash):
                    key = curve.generate()
                    public = key.public_key()
                    self.assertIsInstance(key, ECDSAPrivateKey)
                    self.assertIsInstance(public, ECDSAPublicKey)
                    self.assertIs(key.curve, curve)
                    for encoding in ("der", "raw"):
                        signature = key.sign(b"msg", hash=hash, encoding=encoding)
                        self.assertEqual(
                            signature, key.sign(b"msg", hash=hash, encoding=encoding)
                        )
                        self.assertTrue(
                            public.verify(
                                signature, b"msg", hash=hash, encoding=encoding
                            )
                        )
                        self.assertFalse(
                            public.verify(
                                signature, b"other", hash=hash, encoding=encoding
                            )
                        )
                        hedged = key.sign(
                            b"msg", hash=hash, encoding=encoding, deterministic=False
                        )
                        self.assertNotEqual(hedged, signature)
                        self.assertTrue(
                            public.verify(hedged, b"msg", hash=hash, encoding=encoding)
                        )
                    self.assertEqual(
                        len(key.sign(b"", hash=hash, encoding="raw")), 2 * size
                    )
                    self.assertFalse(public.verify(b"\x30\x00", b"msg", hash=hash))

    def test_recovery_and_low_s(self):
        for curve, _ in CURVES:
            with self.subTest(curve=curve):
                key = curve.generate()
                signature, recovery_id = key.sign_recoverable(
                    b"msg", hash=SHA2.SHA256, encoding="raw"
                )
                recovered = curve.recover_public_key(
                    signature,
                    b"msg",
                    recovery_id=recovery_id,
                    hash=SHA2.SHA256,
                    encoding="raw",
                )
                self.assertEqual(recovered, key.public_key())
                normalized = curve.normalize_s(signature, encoding="raw")
                self.assertTrue(
                    key.public_key().verify(
                        normalized, b"msg", hash=SHA2.SHA256, encoding="raw"
                    )
                )
                for recovery_id in (4, -1, 256, 2**64):
                    with self.assertRaises(ValueError):
                        curve.recover_public_key(
                            signature, b"msg", recovery_id=recovery_id, hash=SHA2.SHA256
                        )
        # secp256k1 signatures are low-S; the high-S twin is rejected (BIP 146).
        key = ECDSA.SECP256K1.generate()
        signature = key.sign(b"msg", hash=SHA2.SHA256, encoding="raw")
        order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        high = signature[:32] + (
            order - int.from_bytes(signature[32:], "big")
        ).to_bytes(32, "big")
        self.assertFalse(
            key.public_key().verify(high, b"msg", hash=SHA2.SHA256, encoding="raw")
        )
        self.assertEqual(ECDSA.SECP256K1.normalize_s(high, encoding="raw"), signature)

    def test_serialization(self):
        for curve, size in CURVES:
            with self.subTest(curve=curve):
                key = curve.generate()
                public = key.public_key()
                self.assertEqual(len(key.to_bytes()), size)
                self.assertEqual(curve.private_key_from_bytes(key.to_bytes()), key)
                for format in ("pkcs8", "sec1"):
                    self.assertEqual(
                        curve.load_private_key_der(
                            key.to_der(format=format), format=format
                        ),
                        key,
                    )
                    self.assertEqual(
                        curve.load_private_key_pem(key.to_pem(format=format)), key
                    )
                encrypted = key.to_pem(password=b"pw")
                self.assertTrue(
                    encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
                )
                self.assertEqual(
                    curve.load_private_key_pem(encrypted, password=b"pw"), key
                )
                self.assertEqual(
                    curve.load_private_key_der(
                        key.to_der(password=b"pw"), password=b"pw"
                    ),
                    key,
                )
                with self.assertRaises(ValueError):
                    curve.load_private_key_pem(encrypted, password=b"wrong")
                with self.assertRaises(ValueError):
                    curve.load_private_key_pem(encrypted)
                with self.assertRaises(ValueError):
                    key.to_der(format="sec1", password=b"pw")
                with self.assertRaises(ValueError):
                    key.to_der(format="pkcs1")
                uncompressed = public.to_bytes()
                compressed = public.to_bytes(compressed=True)
                self.assertEqual(len(uncompressed), 2 * size + 1)
                self.assertEqual(len(compressed), size + 1)
                for point in (uncompressed, compressed):
                    self.assertEqual(curve.public_key_from_bytes(point), public)
                for flag in (False, True):
                    der = public.to_der(compressed=flag)
                    self.assertEqual(curve.load_public_key_der(der), public)
                    self.assertEqual(
                        curve.load_public_key_pem(public.to_pem(compressed=flag)),
                        public,
                    )
                self.assertTrue(public.to_der(compressed=True).endswith(compressed))
                with self.assertRaises(ValueError):
                    curve.private_key_from_bytes(bytes(size))
                with self.assertRaises(ValueError):
                    curve.private_key_from_bytes(key.to_bytes()[1:])
                with self.assertRaises(ValueError):
                    curve.public_key_from_bytes(b"\x00")

    def test_wrong_curve(self):
        key = ECDSA.P256.generate()
        with self.assertRaises(ValueError):
            ECDSA.P384.load_private_key_der(key.to_der())
        with self.assertRaises(ValueError):
            ECDSA.SECP256K1.load_public_key_der(key.public_key().to_der())
        self.assertNotEqual(key, ECDSA.P256.generate())
        self.assertNotEqual(key, object())

    def test_key_contract(self):
        key = ECDSA.P256.generate()
        secret = key.to_bytes()
        for value in (key, key.public_key()):
            self.assertNotIn(secret.hex(), repr(value))
        self.assertEqual(repr(key), "ECDSAPrivateKey(curve=ECDSA.P256)")
        with self.assertRaises(TypeError):
            copy.copy(key)
        with self.assertRaises(TypeError):
            pickle.dumps(key)
        with self.assertRaises(TypeError):
            key.sign(b"msg", hash=object())
        with self.assertRaises(TypeError):
            key.sign("msg", hash=SHA2.SHA256)
        with self.assertRaises(TypeError):
            key.sign(b"msg", SHA2.SHA256)
        with self.assertRaises(ValueError):
            key.sign(b"short", hash=SHA2.SHA256, prehashed=True)
        with self.assertRaises(ValueError):
            key.sign(b"msg", hash=SHA2.SHA256, encoding="p1363")


if __name__ == "__main__":
    unittest.main()
