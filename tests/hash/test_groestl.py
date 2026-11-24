import json
import unittest
from pathlib import Path

from oxcrypto.hash.groestl import GROESTL

# RustCrypto groestl known-answer tests (SHA-3 competition KATs).
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "groestl.json"


class GroestlTests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(GROESTL, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                kwargs = (
                    {"digest_size": vector["digest_size"]}
                    if "digest_size" in vector
                    else {}
                )
                self.assertEqual(algorithm.digest(message, **kwargs), expected)
                self.assertEqual(algorithm.digest_chunks(chunks, **kwargs), expected)
                hasher = algorithm.new(**kwargs)
                hasher.update(message)
                self.assertEqual(hasher.digest(), expected)
                self.assertEqual(hasher.digest_size, len(expected))

    def test_variable_size_matches_fixed_variants(self):
        for size in (28, 32, 48, 64):
            fixed = getattr(GROESTL, f"GROESTL{size * 8}")
            with self.subTest(size=size):
                self.assertEqual(
                    GROESTL.GROESTL.digest(b"abc", digest_size=size),
                    fixed.digest(b"abc"),
                )

    def test_invalid_digest_size(self):
        for algorithm, size in (
            (GROESTL.GROESTL, 0),
            (GROESTL.GROESTL, 65),
            (GROESTL.GROESTL256, 32),
        ):
            with (
                self.subTest(algorithm=algorithm, size=size),
                self.assertRaises(ValueError),
            ):
                algorithm.digest(b"", digest_size=size)
