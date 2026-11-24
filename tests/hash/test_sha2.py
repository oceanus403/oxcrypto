import json
import unittest
from pathlib import Path

from oxcrypto.hash.sha2 import SHA2

# NIST example values: https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
# Additional SHA-2 cases: 1000 zero bytes (SHA-256) and the empty message (SHA-384).

VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "sha2_nist.json"


class Sha2Tests(unittest.TestCase):
    def test_nist_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(SHA2, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector["repeat"]
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)

    def test_chunks_preserve_order_and_allow_empty_chunks(self):
        self.assertEqual(
            SHA2.SHA256.digest_chunks((b"a", b"", b"bc")),
            SHA2.SHA256.digest(b"abc"),
        )

    def test_input_requires_bytes(self):
        with self.assertRaises(TypeError):
            SHA2.SHA256.digest("abc")
        with self.assertRaises(TypeError):
            SHA2.SHA256.digest_chunks([b"a", "bc"])

    def test_iterator_error_propagates(self):
        def chunks():
            yield b"a"
            raise OSError("read failed")

        with self.assertRaisesRegex(OSError, "read failed"):
            SHA2.SHA256.digest_chunks(chunks())
