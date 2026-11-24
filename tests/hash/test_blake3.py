import json
import unittest
from pathlib import Path

from oxcrypto.hash.blake3 import BLAKE3

# Official BLAKE3 test vectors: https://github.com/BLAKE3-team/BLAKE3/blob/1.8.7/test_vectors/test_vectors.json
# The input of length n is bytes i % 251 for i in range(n). Entries with digest_size 131 cover hash, keyed_hash and derive_key extended output.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "blake3.json"


def official_message(length: int) -> bytes:
    return bytes(i % 251 for i in range(length))


def options(vector: dict) -> dict:
    kwargs = {
        name: bytes.fromhex(vector[f"{name}_hex"])
        for name in ("key", "salt", "person")
        if f"{name}_hex" in vector
    }
    if "digest_size" in vector:
        kwargs["digest_size"] = vector["digest_size"]
    if "derive_key_context" in vector:
        kwargs["derive_key_context"] = vector["derive_key_context"]
    return kwargs


class Blake3Tests(unittest.TestCase):
    def test_official_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            message = official_message(vector["input_len"])
            expected = bytes.fromhex(vector["digest_hex"])
            kwargs = options(vector)
            with self.subTest(length=vector["input_len"], kwargs=kwargs):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                self.assertEqual(BLAKE3.BLAKE3.digest(message, **kwargs), expected)
                self.assertEqual(
                    BLAKE3.BLAKE3.digest_chunks(chunks, **kwargs), expected
                )
                hasher = BLAKE3.BLAKE3.new(**kwargs)
                hasher.update(message)
                self.assertEqual(hasher.digest(), expected)
                # Shorter outputs are prefixes of the extended output.
                short = {**kwargs, "digest_size": 7}
                self.assertEqual(BLAKE3.BLAKE3.digest(message, **short), expected[:7])

    def test_invalid_parameters(self):
        for kwargs in (
            {"digest_size": 0},
            {"key": bytes(31)},
            {"key": bytes(33)},
            {"key": bytes(32), "derive_key_context": "context"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                BLAKE3.BLAKE3.new(**kwargs)

    def test_oversized_output_raises_memory_error(self):
        hasher = BLAKE3.BLAKE3.new(digest_size=2**62)
        with self.assertRaises(MemoryError):
            hasher.digest()

    def test_wrong_option_types(self):
        with self.assertRaises(TypeError):
            BLAKE3.BLAKE3.digest(b"", key="0" * 32)
        with self.assertRaises(TypeError):
            BLAKE3.BLAKE3.digest(b"", derive_key_context=b"context")
