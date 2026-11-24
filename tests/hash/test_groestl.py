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
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
