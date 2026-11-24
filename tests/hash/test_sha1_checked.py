import json
import unittest
from pathlib import Path

from oxcrypto.hash.sha1_checked import SHA1_CHECKED

# RustCrypto sha1-checked known-answer tests, plus the official SHA-1 is a Shambles
# collision pair. Default Digest output is the mitigated hash when a collision is found.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "sha1_checked.json"


class Sha1CheckedTests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(SHA1_CHECKED, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"])
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)

                result = algorithm.try_digest(message)
                self.assertEqual(result.digest, expected)
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                chunked = algorithm.try_digest_chunks(chunks)
                self.assertEqual(chunked.digest, expected)

                status = vector.get("collision_status", "ok")
                self.assertEqual(result.status, status)
                self.assertEqual(chunked.status, status)
                self.assertEqual(result.has_collision, status != "ok")
                self.assertEqual(chunked.has_collision, status != "ok")
