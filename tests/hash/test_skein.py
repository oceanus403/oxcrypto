import json
import unittest
from pathlib import Path

from oxcrypto.hash.skein import SKEIN

# RustCrypto skein known-answer tests (Skein specification / SHA-3 competition KATs).
# Output sizes outside the RustCrypto aliases (128, 160, 224, 384 bits) come from pyskein, which wraps the Skein 1.3 reference code.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "skein.json"


class SkeinTests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(SKEIN, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
                hasher = algorithm.new()
                hasher.update(message)
                self.assertEqual(hasher.digest(), expected)
                self.assertEqual(hasher.digest_size, len(expected))
