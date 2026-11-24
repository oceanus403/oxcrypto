import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto.signature.schnorr import SCHNORR, SchnorrPrivateKey, SchnorrPublicKey

# Vectors: BIP 340 reference test-vectors.csv (bitcoin/bips).

DATA = Path(__file__).resolve().parents[1] / "data" / "signature"


class SchnorrTests(unittest.TestCase):
    def test_bip340_vectors(self):
        vectors = json.loads((DATA / "bip340.json").read_text(encoding="utf-8"))
        for vector in vectors:
            with self.subTest(index=vector["index"]):
                msg = bytes.fromhex(vector["message"])
                signature = bytes.fromhex(vector["signature"])
                valid = vector["verification result"] == "TRUE"
                if vector["secret key"]:
                    key = SCHNORR.BIP340.private_key_from_bytes(
                        bytes.fromhex(vector["secret key"])
                    )
                    aux = bytes.fromhex(vector["aux_rand"])
                    self.assertEqual(key.sign(msg, aux_rand=aux), signature)
                    self.assertEqual(
                        key.public_key().to_bytes().hex().upper(), vector["public key"]
                    )
                try:
                    public = SCHNORR.BIP340.public_key_from_bytes(
                        bytes.fromhex(vector["public key"])
                    )
                except ValueError:
                    self.assertFalse(valid)
                    continue
                self.assertEqual(public.verify(signature, msg), valid)

    def test_contract(self):
        key = SCHNORR.BIP340.generate()
        public = key.public_key()
        self.assertIsInstance(key, SchnorrPrivateKey)
        self.assertIsInstance(public, SchnorrPublicKey)
        signature = key.sign(b"msg")
        self.assertEqual(len(signature), 64)
        self.assertNotEqual(signature, key.sign(b"msg"))
        self.assertTrue(public.verify(signature, b"msg"))
        self.assertFalse(public.verify(signature, b"other"))
        self.assertFalse(public.verify(signature[:-1], b"msg"))
        self.assertEqual(SCHNORR.BIP340.private_key_from_bytes(key.to_bytes()), key)
        self.assertEqual(
            SCHNORR.BIP340.public_key_from_bytes(public.to_bytes()), public
        )
        self.assertNotEqual(key, SCHNORR.BIP340.generate())
        self.assertNotIn(key.to_bytes().hex(), repr(key))
        with self.assertRaises(TypeError):
            copy.copy(key)
        with self.assertRaises(TypeError):
            pickle.dumps(key)
        with self.assertRaises(ValueError):
            key.sign(b"msg", aux_rand=b"short")
        with self.assertRaises(ValueError):
            SCHNORR.BIP340.private_key_from_bytes(bytes(32))
        with self.assertRaises(ValueError):
            SCHNORR.BIP340.public_key_from_bytes(bytes(31))
        with self.assertRaises(TypeError):
            key.sign("msg")


if __name__ == "__main__":
    unittest.main()
