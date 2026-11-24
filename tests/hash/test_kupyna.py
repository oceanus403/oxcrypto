import json
import unittest
from pathlib import Path

from oxcrypto.hash.kupyna import KUPYNA

# RustCrypto kupyna known-answer tests (DSTU 7564:2014 / IACR ePrint 2015/885).
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "kupyna.json"


class KupynaTests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(KUPYNA, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
