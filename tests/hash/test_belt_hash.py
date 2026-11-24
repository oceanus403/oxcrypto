import json
import unittest
from pathlib import Path

from oxcrypto.hash.belt_hash import BELT_HASH

# RustCrypto belt-hash known-answer tests (STB 34.101.31 BelT).
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "belt_hash.json"


class BeltHashTests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(BELT_HASH, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
