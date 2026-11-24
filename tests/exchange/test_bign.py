import copy
import pickle
import unittest

from oxcrypto.exchange.bign import BIGN, BIGNPrivateKey, BIGNPublicKey

# STB 34.101.45 Table B.1 key pair and the PKCS#8 document from the bignp256 tests.
# No published BIGN Diffie-Hellman known-answer vector was found, so exchange is
# checked against the generator (d * G is Q) and for agreement between both parties.
D = bytes.fromhex("1f66b5b84b7339674533f0329c74f21834281fed0732429e0c79235fc273e269")
Q = bytes.fromhex(
    "bd1a5650179d79e03fcee49d4c2bd5ddf54ce46d0cf11e4ff87bf7a890857fd0"
    "7ac6a60361e8c8173491686d461b2826190c2eda5909054a9ab84d2ab9d99a90"
)
PKCS8 = bytes.fromhex(
    "303f0201003018060a2a7000020022652d0201060a2a7000020022652d03010420" + D.hex()
)


class BIGNTests(unittest.TestCase):
    def test_vectors(self):
        key = BIGN.P256.private_key_from_bytes(D)
        self.assertEqual(key.public_key().to_bytes(), Q)
        self.assertEqual(key.to_der(), PKCS8)
        self.assertEqual(BIGN.P256.load_private_key_der(PKCS8), key)
        one = BIGN.P256.private_key_from_bytes(b"\x01" + bytes(31))
        self.assertEqual(key.exchange(one.public_key()), Q[:32])

    def test_exchange_and_serialization(self):
        alice, bob = BIGN.P256.generate(), BIGN.P256.generate()
        self.assertIsInstance(alice, BIGNPrivateKey)
        self.assertIsInstance(alice.public_key(), BIGNPublicKey)
        self.assertIs(alice.curve, BIGN.P256)
        shared = alice.exchange(bob.public_key())
        self.assertEqual(len(shared), 32)
        self.assertEqual(shared, bob.exchange(alice.public_key()))
        self.assertEqual(BIGN.P256.private_key_from_bytes(alice.to_bytes()), alice)
        self.assertEqual(BIGN.P256.load_private_key_pem(alice.to_pem()), alice)
        self.assertEqual(
            BIGN.P256.load_private_key_der(
                alice.to_der(password=b"pw"), password=b"pw"
            ),
            alice,
        )
        self.assertEqual(
            BIGN.P256.load_private_key_pem(
                alice.to_pem(password=b"pw"), password=b"pw"
            ),
            alice,
        )
        public = alice.public_key()
        self.assertEqual(BIGN.P256.public_key_from_bytes(public.to_bytes()), public)
        self.assertEqual(BIGN.P256.load_public_key_der(public.to_der()), public)
        self.assertEqual(BIGN.P256.load_public_key_pem(public.to_pem()), public)

    def test_errors(self):
        key = BIGN.P256.generate()
        for data in (b"", b"\x00" * 32, b"\xff" * 32, D + b"\x00"):
            with self.assertRaises(ValueError):
                BIGN.P256.private_key_from_bytes(data)
        for data in (b"", Q[:-1], b"\x00" * 64, b"\x04" + Q):
            with self.assertRaises(ValueError):
                BIGN.P256.public_key_from_bytes(data)
        with self.assertRaises(ValueError):
            key.to_der(format="sec1")
        with self.assertRaises(ValueError):
            key.public_key().to_der(format="pkcs1")
        with self.assertRaises(ValueError):
            BIGN.P256.load_private_key_der(key.to_der(password=b"pw"), password=b"no")
        with self.assertRaises(ValueError):
            BIGN.P256.load_private_key_pem(key.to_pem(password=b"pw"))
        with self.assertRaises(ValueError):
            BIGN.P256.load_public_key_pem(key.to_pem())
        with self.assertRaises(TypeError):
            BIGN.P256.private_key_from_bytes("00" * 32)

    def test_contract(self):
        key = BIGN.P256.generate()
        self.assertNotIn(key.to_bytes().hex(), repr(key))
        self.assertEqual(repr(key), "BIGNPrivateKey(curve=BIGN.P256)")
        self.assertEqual(repr(key.public_key()), "BIGNPublicKey(curve=BIGN.P256)")
        self.assertNotEqual(key, BIGN.P256.generate())
        self.assertNotEqual(key, key.to_bytes())
        with self.assertRaises(TypeError):
            copy.copy(key)
        with self.assertRaises(TypeError):
            pickle.dumps(key)


if __name__ == "__main__":
    unittest.main()
