import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto import InvalidTag
from oxcrypto.vrf.ecvrf import ECVRF

# Vectors: C2SP vrf-r255 (https://c2sp.org/vrf-r255) "Test vector" section, the
# same vector as vrf-r255 0.1.0 src/lib.rs `test_vector`.
DATA = Path(__file__).resolve().parents[1] / "data" / "vrf"


class EcvrfTests(unittest.TestCase):
    def test_vectors(self):
        path = DATA / "ecvrf_ristretto255_sha512.json"
        for vector in json.loads(path.read_text(encoding="utf-8")):
            algorithm = getattr(ECVRF, vector["variant"])
            sk, pk, alpha, pi, beta = (
                bytes.fromhex(vector[name])
                for name in ("sk_hex", "pk_hex", "alpha_hex", "pi_hex", "beta_hex")
            )
            key = algorithm.load_private_bytes(sk)
            self.assertEqual(key.to_bytes(), sk)
            self.assertEqual(key.public_key().to_bytes(), pk)
            self.assertEqual(algorithm.load_public_bytes(pk), key.public_key())
            self.assertEqual(key.prove(alpha), pi)
            self.assertEqual(
                algorithm.load_public_bytes(pk).verify_and_hash(pi, alpha), beta
            )
            self.assertTrue(key.public_key().verify(pi, alpha))
            self.assertFalse(key.public_key().verify(pi, alpha + b"x"))
            with self.assertRaises(InvalidTag):
                key.public_key().verify_and_hash(pi, alpha + b"x")
            tampered = bytearray(pi)
            tampered[40] ^= 1
            with self.assertRaises(InvalidTag):
                key.public_key().verify_and_hash(bytes(tampered), alpha)

    def test_contract(self):
        algorithm = ECVRF.RISTRETTO255_SHA512
        key = algorithm.generate()
        public = key.public_key()
        self.assertIs(key.algorithm, algorithm)
        self.assertIs(public.algorithm, algorithm)
        self.assertNotEqual(key, algorithm.generate())
        self.assertNotEqual(public, algorithm.generate().public_key())
        self.assertEqual(algorithm.load_private_bytes(key.to_bytes()), key)
        self.assertNotIn(key.to_bytes().hex(), repr(key))
        proof = key.prove(b"alpha")
        self.assertEqual(proof, key.prove(b"alpha"))
        self.assertEqual(len(proof), 80)
        self.assertEqual(len(public.verify_and_hash(proof, b"alpha")), 64)
        with self.assertRaises(InvalidTag):
            algorithm.generate().public_key().verify_and_hash(proof, b"alpha")
        self.assertEqual(len(key.prove(b"")), 80)
        with self.assertRaises(TypeError):
            copy.copy(key)
        with self.assertRaises(TypeError):
            pickle.dumps(key)

    def test_invalid(self):
        algorithm = ECVRF.RISTRETTO255_SHA512
        key = algorithm.generate()
        public = key.public_key()
        for bad in (b"", bytes(31), bytes(32), b"\xff" * 32):
            with (
                self.subTest(bad=bad),
                self.assertRaisesRegex(ValueError, "private key"),
            ):
                algorithm.load_private_bytes(bad)
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            algorithm.load_public_bytes(bytes(31))
        with self.assertRaisesRegex(ValueError, "invalid"):
            algorithm.load_public_bytes(b"\xff" * 32)
        with self.assertRaises(InvalidTag):
            public.verify_and_hash(b"\xff" * 80, b"a")
        self.assertFalse(public.verify(bytes(79), b"a"))
        with self.assertRaises(InvalidTag):
            public.verify_and_hash(bytes(79), b"a")
        for bad in ("text", bytearray(32), memoryview(bytes(32)), None):
            with self.subTest(bad=type(bad)):
                with self.assertRaises(TypeError):
                    algorithm.load_private_bytes(bad)
                with self.assertRaises(TypeError):
                    key.prove(bad)
                with self.assertRaises(TypeError):
                    public.verify_and_hash(bytes(80), bad)
        with self.assertRaises(TypeError):
            key.prove(alpha=b"a")
