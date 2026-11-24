import json
import unittest
from pathlib import Path

from oxcrypto.hash.keccak import KECCAK

# Empty and "abc" match the well-known Keccak team values; keccak-256("") is also Ethereum's.
# KECCAK256_FULL is the 200-byte Keccak-256 state (RustCrypto Keccak256Full).
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "keccak.json"


class KeccakTests(unittest.TestCase):
    def test_known_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(KECCAK, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"])
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(algorithm.digest(message), expected)
                self.assertEqual(algorithm.digest_chunks(chunks), expected)

    def test_full_state_starts_with_keccak256(self):
        message = b"abc"
        full = KECCAK.KECCAK256_FULL.digest(message)
        self.assertEqual(len(full), 200)
        self.assertEqual(full[:32], KECCAK.KECCAK256.digest(message))
