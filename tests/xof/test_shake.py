import json
import unittest
from pathlib import Path

from oxcrypto.xof.shake import SHAKE

# First ShortMsg and LongMsg cases, plus the longest byte output for each SHAKE.
# https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing
VECTORS = Path(__file__).resolve().parents[1] / "data" / "xof" / "shake_nist.json"


class ShakeTests(unittest.TestCase):
    def test_shake_nist_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(SHAKE, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"])
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(
                algorithm=algorithm, length=len(message), output=len(expected)
            ):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message, len(expected)), expected)
                self.assertEqual(
                    algorithm.digest_chunks(chunks, length=len(expected)), expected
                )

    def test_shake_zero_length(self):
        self.assertEqual(SHAKE.SHAKE128.digest(b"abc", 0), b"")
        self.assertEqual(SHAKE.SHAKE256.digest_chunks((b"a", b"", b"bc"), 0), b"")

    def test_shake_negative_length(self):
        with self.assertRaises(ValueError):
            SHAKE.SHAKE128.digest(b"abc", -1)
        with self.assertRaises(ValueError):
            SHAKE.SHAKE256.digest_chunks((b"abc",), -1)

    def test_shake_requires_bytes(self):
        with self.assertRaises(TypeError):
            SHAKE.SHAKE128.digest("abc", 16)
        with self.assertRaises(TypeError):
            SHAKE.SHAKE128.digest_chunks((b"a", "bc"), 16)

    def test_shake_iterator_error_propagates(self):
        def chunks():
            yield b"a"
            raise OSError("read failed")

        with self.assertRaisesRegex(OSError, "read failed"):
            SHAKE.SHAKE128.digest_chunks(chunks(), 16)
