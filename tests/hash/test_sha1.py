import json
import unittest
from pathlib import Path

from oxcrypto.hash.sha1 import SHA1

# FIPS 180-1 / RustCrypto sha1 known-answer tests.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "sha1.json"


class Sha1Tests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(SHA1, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
