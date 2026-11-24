import base64
import json
import unittest
from pathlib import Path

from oxcrypto.password.argon2 import ARGON2, Parameters

DATA = Path(__file__).resolve().parents[1] / "data" / "password"
VECTORS = DATA / "argon2_reference.json"


def b64(data):
    return base64.b64encode(data).decode().rstrip("=")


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

    def test_rfc9106_vectors_verify_with_secret_and_associated_data(self):
        lines = (DATA / "argon2_rfc9106.txt").read_text(encoding="utf-8").splitlines()
        version, memory, time, lanes, _ = lines[1].split()
        password, salt, secret, data = (bytes.fromhex(line) for line in lines[2:6])
        for line in lines[6:]:
            name, tag = line.split()
            with self.subTest(variant=name):
                algorithm = getattr(ARGON2, name.upper())
                encoded = (
                    f"${name}$v={version}$m={memory},t={time},p={lanes},"
                    f"data={b64(data)}${b64(salt)}${b64(bytes.fromhex(tag))}"
                )
                self.assertTrue(algorithm.verify(password, encoded, secret=secret))
                self.assertFalse(algorithm.verify(password, encoded))
                self.assertFalse(algorithm.verify(password, encoded, secret=b"x"))

    def test_hash_options(self):
        algorithm = ARGON2.ARGON2ID
        password = b"example password"
        params = Parameters(memory_cost=1024, time_cost=2, parallelism=1)
        encoded = algorithm.hash(password, params=params)
        self.assertTrue(encoded.startswith("$argon2id$v=19$m=1024,t=2,p=1$"))
        self.assertTrue(algorithm.verify(password, encoded))

        encoded = ARGON2.ARGON2I.hash(password, params=params, version=16)
        self.assertTrue(encoded.startswith("$argon2i$v=16$m=1024,t=2,p=1$"))
        self.assertTrue(ARGON2.ARGON2I.verify(password, encoded))
        versionless = encoded.replace("$v=16$", "$")
        self.assertTrue(ARGON2.ARGON2I.verify(password, versionless))

        encoded = algorithm.hash(
            password,
            params=params,
            secret=b"pepper",
            associated_data=b"user-42",
        )
        self.assertIn(f",data={b64(b'user-42')}$", encoded)
        self.assertTrue(algorithm.verify(password, encoded, secret=b"pepper"))
        self.assertFalse(algorithm.verify(password, encoded))
        self.assertFalse(algorithm.verify(b"wrong", encoded, secret=b"pepper"))

    def test_hash_rejects_invalid_options(self):
        algorithm = ARGON2.ARGON2ID
        for options in (
            {"version": 17},
            {"params": Parameters(memory_cost=8)},
            {"params": Parameters(time_cost=0)},
            {"associated_data": bytes(33)},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                algorithm.hash(b"password", **options)
        with self.assertRaises(TypeError):
            algorithm.hash(b"password", secret="pepper")
