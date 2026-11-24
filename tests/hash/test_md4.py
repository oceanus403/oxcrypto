import json
import unittest
from pathlib import Path

from oxcrypto.hash.md4 import MD4

# RFC 1320 / RustCrypto md4 known-answer tests.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "md4.json"


class Md4Tests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(MD4, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
