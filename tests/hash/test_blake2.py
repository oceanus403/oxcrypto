import json
import unittest
from pathlib import Path

from oxcrypto.hash.blake2 import BLAKE2

# Official BLAKE2 known-answer tests (https://github.com/BLAKE2/BLAKE2/blob/master/testvectors/blake2-kat.json) for BLAKE2B512 and BLAKE2S256, plus parameterized BLAKE2B256/BLAKE2B128/BLAKE2S128 from the same unkeyed messages.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "blake2.json"


class Blake2Tests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(BLAKE2, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
