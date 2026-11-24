import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto.exchange.ecdh import ECDH, ECDHPrivateKey, ECDHPublicKey

# Vectors: C2SP Wycheproof testvectors_v1 (ecdh_*_test.json, SPKI public keys)
# and NIST CAVP KAS ECC CDH primitive test vectors (SP 800-56A).

DATA = Path(__file__).resolve().parents[1] / "data" / "exchange"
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
CURVES = [(getattr(ECDH, name), size) for name, size in SIZES.items()]


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def scalar(size, value):
    return int(value, 16).to_bytes(size, "big")


class ECDHTests(unittest.TestCase):
    def test_wycheproof(self):
        for group in load("ecdh_wycheproof.json"):
            curve = getattr(ECDH, group["curve"])
            size = SIZES[group["curve"]]
            for tc_id, public, private, shared, result in group["tests"]:
                if result == "acceptable":
                    continue
                with self.subTest(curve=curve, tc_id=tc_id):
                    key = curve.private_key_from_bytes(scalar(size, private))
                    if result == "valid":
                        peer = curve.load_public_key_der(bytes.fromhex(public))
                        self.assertEqual(key.exchange(peer).hex(), shared)
                    else:
                        with self.assertRaises(ValueError):
                            key.exchange(
                                curve.load_public_key_der(bytes.fromhex(public))
                            )

    def test_cavp(self):
        for group in load("ecdh_cavp.json"):
            curve = getattr(ECDH, group["curve"])
            size = SIZES[group["curve"]]
            for index, test in enumerate(group["tests"]):
                with self.subTest(curve=curve, index=index):
                    key = curve.private_key_from_bytes(scalar(size, test["dIUT"]))
                    peer = curve.public_key_from_bytes(
                        b"\x04"
                        + scalar(size, test["QCAVSx"])
                        + scalar(size, test["QCAVSy"])
                    )
                    self.assertEqual(
                        key.public_key().to_bytes(),
                        b"\x04"
                        + scalar(size, test["QIUTx"])
                        + scalar(size, test["QIUTy"]),
                    )
                    self.assertEqual(key.exchange(peer), scalar(size, test["ZIUT"]))

    def test_openssl_brainpool_t1(self):
        # Wycheproof and CAVP have no t1 vectors; these were generated with OpenSSL 3.0.2.
        for group in load("ecdh_openssl_brainpool_t1.json"):
            curve = getattr(ECDH, group["curve"])
            for index, test in enumerate(group["tests"]):
                with self.subTest(curve=curve, index=index):
                    key = curve.load_private_key_der(bytes.fromhex(test["private"]))
                    peer = curve.load_public_key_der(bytes.fromhex(test["public"]))
                    self.assertEqual(key.exchange(peer).hex(), test["shared"])

    def test_exchange_and_serialization(self):
        for curve, size in CURVES:
            with self.subTest(curve=curve):
                alice, bob = curve.generate(), curve.generate()
                self.assertIsInstance(alice, ECDHPrivateKey)
                self.assertIsInstance(alice.public_key(), ECDHPublicKey)
                self.assertIs(alice.curve, curve)
                shared = alice.exchange(bob.public_key())
                self.assertEqual(len(shared), size)
                self.assertEqual(shared, bob.exchange(alice.public_key()))
                self.assertEqual(curve.private_key_from_bytes(alice.to_bytes()), alice)
                for format in ("pkcs8", "sec1"):
                    der = alice.to_der(format=format)
                    self.assertEqual(
                        curve.load_private_key_der(der, format=format), alice
                    )
                    self.assertEqual(
                        curve.load_private_key_pem(alice.to_pem(format=format)), alice
                    )
                self.assertEqual(
                    curve.load_private_key_pem(
                        alice.to_pem(password=b"pw"), password=b"pw"
                    ),
                    alice,
                )
                public = alice.public_key()
                for flag in (False, True):
                    self.assertEqual(
                        curve.public_key_from_bytes(public.to_bytes(compressed=flag)),
                        public,
                    )
                    self.assertEqual(
                        curve.load_public_key_der(public.to_der(compressed=flag)),
                        public,
                    )
                    self.assertEqual(
                        curve.load_public_key_pem(public.to_pem(compressed=flag)),
                        public,
                    )

    def test_contract(self):
        key = ECDH.P256.generate()
        self.assertNotIn(key.to_bytes().hex(), repr(key))
        self.assertEqual(repr(key), "ECDHPrivateKey(curve=ECDH.P256)")
        self.assertNotEqual(key, ECDH.P256.generate())
        with self.assertRaises(TypeError):
            copy.copy(key)
        with self.assertRaises(TypeError):
            pickle.dumps(key)
        with self.assertRaises(ValueError):
            key.exchange(ECDH.P384.generate().public_key())
        with self.assertRaises(TypeError):
            key.exchange(b"not a key")
        with self.assertRaises(ValueError):
            ECDH.P384.load_private_key_der(key.to_der())
        with self.assertRaises(ValueError):
            ECDH.P256.load_private_key_der(key.to_der(), format="pkcs1")
        with self.assertRaises(ValueError):
            ECDH.P256.load_public_key_pem(key.to_pem())


if __name__ == "__main__":
    unittest.main()
