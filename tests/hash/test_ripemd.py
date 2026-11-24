import json
import unittest
from pathlib import Path

from oxcrypto.hash.ripemd import RIPEMD

# RustCrypto ripemd known-answer tests (ISO/IEC 10118-3 / official RIPEMD vectors).
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "ripemd.json"


class RipemdTests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(RIPEMD, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
