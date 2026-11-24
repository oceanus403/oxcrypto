import base64
import json
import unittest
from pathlib import Path

from oxcrypto.password.argon2 import ARGON2, Parameters

VECTORS = (
    Path(__file__).resolve().parents[1] / "data" / "password" / "argon2_reference.json"
)


class Argon2Tests(unittest.TestCase):
    def test_reference_vectors(self):
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        password = vectors["password"].encode("ascii")
        salt = vectors["salt"].encode("ascii")
        params = Parameters(**vectors["parameters"])
        for variant, encoded in vectors["hashes"].items():
            with self.subTest(variant=variant):
                algorithm = getattr(ARGON2, variant)
                expected = base64.b64decode(encoded.rsplit("$", 1)[1] + "=")
                self.assertEqual(
                    algorithm.derive(
                        password, salt=salt, params=params, length=len(expected)
                    ),
                    expected,
                )
                self.assertTrue(algorithm.verify(password, encoded))
                self.assertFalse(algorithm.verify(b"wrong password", encoded))

    def test_hash_roundtrip_and_defaults(self):
        params = Parameters()
        self.assertEqual(
            (params.memory_cost, params.time_cost, params.parallelism), (65536, 3, 4)
        )
        algorithm = ARGON2.ARGON2ID
        password = b"example password"
        encoded = algorithm.hash(password)
        self.assertTrue(encoded.startswith("$argon2id$v=19$m=65536,t=3,p=4$"))
        self.assertTrue(algorithm.verify(password, encoded))
        self.assertFalse(algorithm.verify(b"wrong password", encoded))
        self.assertFalse(ARGON2.ARGON2I.verify(password, encoded))
        self.assertNotEqual(
            encoded.split("$")[4], algorithm.hash(password).split("$")[4]
        )

    def test_invalid_phc(self):
        with self.assertRaises(ValueError):
            ARGON2.ARGON2ID.verify(b"password", "invalid PHC string")

    def test_derive_validates_length_and_costs(self):
        algorithm = ARGON2.ARGON2ID
        with self.assertRaises(ValueError):
            algorithm.derive(
                b"password", salt=b"somesalt", params=Parameters(), length=3
            )
        with self.assertRaises(ValueError):
            algorithm.derive(
                b"password",
                salt=b"somesalt",
                params=Parameters(memory_cost=8),
                length=16,
            )
