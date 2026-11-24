import json
import unittest
from pathlib import Path

from oxcrypto.hash.gost94 import GOST94

# RustCrypto gost94 known-answer tests, plus GOST engine / UAPKI reference vectors for CryptoPro and GOST94_UA.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "gost94.json"


class Gost94Tests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(GOST94, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
