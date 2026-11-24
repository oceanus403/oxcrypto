import json
import unittest
from pathlib import Path

from oxcrypto.hash.sha3 import SHA3

# First ShortMsg and LongMsg cases from the NIST CAVP SHA-3 files.
# https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "sha3_nist.json"


class Sha3Tests(unittest.TestCase):
    def test_sha3_nist_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(SHA3, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"])
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)
