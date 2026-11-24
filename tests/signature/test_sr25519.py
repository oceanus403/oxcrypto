"""sr25519 tests.

There are no published sr25519 test vectors; the vectors in
`sr25519.json` were produced with schnorrkel 0.11.5 (see each `source`).
"""

import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto.signature.sr25519 import SR25519

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[1] / "data" / "signature" / "sr25519.json"
    ).read_text(encoding="utf-8")
)
ALG = SR25519.SR25519
CTX = b"substrate"


class Sr25519Tests(unittest.TestCase):
    def test_key_vectors(self):
        for vector in VECTORS["keys"]:
            with self.subTest(source=vector["source"]):
                secret = bytes.fromhex(vector["secret"])
                key = ALG.load_private_bytes(secret)
                self.assertEqual(key.to_bytes(), secret)
                self.assertEqual(key.public_key().to_bytes().hex(), vector["public"])
                if "seed" in vector:
                    seeded = ALG.load_private_bytes(bytes.fromhex(vector["seed"]))
                    self.assertEqual(seeded.to_bytes(), secret)
                    self.assertEqual(seeded, key)

    def test_signature_vectors(self):
        for vector in VECTORS["signatures"]:
            public = ALG.load_public_bytes(bytes.fromhex(vector["public"]))
            context = vector["context"].encode()
            message = bytes.fromhex(vector["message"])
            signature = bytes.fromhex(vector["signature"])
            self.assertIs(public.verify(signature, message, context=context), True)
            self.assertFalse(public.verify(signature, message + b"!", context=context))
            self.assertFalse(public.verify(signature, message, context=b"other"))
            tampered = bytes([signature[0] ^ 1]) + signature[1:]
            self.assertFalse(public.verify(tampered, message, context=context))
            self.assertFalse(public.verify(signature[:-1], message, context=context))
            # schnorrkel rejects signatures without the marker bit (Ed25519-style).
            unmarked = signature[:-1] + bytes([signature[-1] & 0x7F])
            self.assertFalse(public.verify(unmarked, message, context=context))

    def test_sign_verify(self):
        key = ALG.generate()
        public = key.public_key()
        signature = key.sign(b"message", context=CTX)
        self.assertEqual(len(signature), 64)
        self.assertTrue(public.verify(signature, b"message", context=CTX))
        self.assertNotEqual(key.sign(b"message", context=CTX), signature)
        self.assertNotEqual(ALG.generate(), key)
        self.assertEqual(ALG.load_public_bytes(public.to_bytes()), public)
        self.assertEqual(ALG.load_private_bytes(key.to_bytes()), key)
        self.assertIs(key.algorithm, ALG)
        self.assertIs(public.algorithm, ALG)

    def test_invalid_keys(self):
        for data in (b"", bytes(31), bytes(33), bytes(63), bytes(65)):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                ALG.load_private_bytes(data)
        with self.assertRaises(ValueError):
            ALG.load_private_bytes(b"\xff" * 64)
        for data in (bytes(31), b"\xff" * 32):
            with self.subTest(public=data.hex()), self.assertRaises(ValueError):
                ALG.load_public_bytes(data)

    def test_wrong_types(self):
        key = ALG.generate()
        with self.assertRaises(TypeError):
            ALG.load_private_bytes("seed")
        with self.assertRaises(TypeError):
            key.sign("message", context=CTX)
        with self.assertRaises(TypeError):
            key.sign(b"message")
        with self.assertRaises(TypeError):
            key.sign(b"message", CTX)
        with self.assertRaises(TypeError):
            key.public_key().verify(b"", b"message")

    def test_no_secret_leak_copy_or_pickle(self):
        key = ALG.generate()
        self.assertEqual(repr(key), "Sr25519PrivateKey(algorithm=SR25519.SR25519)")
        self.assertEqual(
            repr(key.public_key()), "Sr25519PublicKey(algorithm=SR25519.SR25519)"
        )
        with self.assertRaises(TypeError):
            pickle.dumps(key)
        with self.assertRaises(TypeError):
            copy.copy(key)
        with self.assertRaises(TypeError):
            copy.deepcopy(key)
