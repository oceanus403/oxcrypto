import json
import unittest
from pathlib import Path

from oxcrypto.hash.blake3 import BLAKE3

# Official BLAKE3 test vectors: https://github.com/BLAKE3-team/BLAKE3/blob/1.8.7/test_vectors/test_vectors.json
# The input of length n is bytes i % 251 for i in range(n). These tests cover the unkeyed 32-byte digest.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "blake3.json"


def official_message(length: int) -> bytes:
    return bytes(i % 251 for i in range(length))


class Blake3Tests(unittest.TestCase):
    def test_official_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            message = official_message(vector["input_len"])
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(length=vector["input_len"]):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(BLAKE3.BLAKE3.digest(message), expected)
                self.assertEqual(BLAKE3.BLAKE3.digest_chunks(chunks), expected)
