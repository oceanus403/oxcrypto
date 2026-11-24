import json
import unittest
from pathlib import Path

from oxcrypto.hash.blake2 import BLAKE2

# Official BLAKE2 known-answer tests (https://github.com/BLAKE2/BLAKE2/blob/master/testvectors/blake2-kat.json) for BLAKE2B512 and BLAKE2S256,
# plus parameterized BLAKE2B256/BLAKE2B128/BLAKE2S128 from the same unkeyed messages, keyed BLAKE2B/BLAKE2S and unkeyed BLAKE2BP/BLAKE2SP.
# Vectors marked "source": "cpython-hashlib" (digest_size, salt, person) come from CPython's hashlib, which wraps the BLAKE2 reference code.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "hash" / "blake2.json"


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


class Blake2Tests(unittest.TestCase):
    def test_reference_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            algorithm = getattr(BLAKE2, vector["algorithm"])
            message = bytes.fromhex(vector["message_hex"]) * vector.get("repeat", 1)
            expected = bytes.fromhex(vector["digest_hex"])
            with self.subTest(algorithm=algorithm, length=len(message)):
                chunks = (message[i : i + 31] for i in range(0, len(message), 31))
                kwargs = options(vector)
                self.assertEqual(algorithm.digest(message, **kwargs), expected)
                self.assertEqual(algorithm.digest_chunks(chunks, **kwargs), expected)
                hasher = algorithm.new(**kwargs)
                hasher.update(message)
                self.assertEqual(hasher.digest(), expected)
                self.assertEqual(hasher.digest_size, len(expected))

    def test_invalid_parameters(self):
        cases = [
            (BLAKE2.BLAKE2B512, {"digest_size": 32}),
            (BLAKE2.BLAKE2B, {"digest_size": 0}),
            (BLAKE2.BLAKE2B, {"digest_size": 65}),
            (BLAKE2.BLAKE2S, {"digest_size": 33}),
            (BLAKE2.BLAKE2B, {"key": bytes(65)}),
            (BLAKE2.BLAKE2S, {"key": bytes(33)}),
            (BLAKE2.BLAKE2B, {"salt": bytes(17)}),
            (BLAKE2.BLAKE2S, {"person": bytes(9)}),
            (BLAKE2.BLAKE2BP, {"key": b"k"}),
            (BLAKE2.BLAKE2SP, {"salt": b"s"}),
            (BLAKE2.BLAKE2BP, {"digest_size": 65}),
        ]
        for algorithm, kwargs in cases:
            with (
                self.subTest(algorithm=algorithm, kwargs=kwargs),
                self.assertRaises(ValueError),
            ):
                algorithm.new(**kwargs)

    def test_options_are_keyword_only_bytes(self):
        with self.assertRaises(TypeError):
            BLAKE2.BLAKE2B.digest(b"", 32)
        with self.assertRaises(TypeError):
            BLAKE2.BLAKE2B.digest(b"", key="key")

    def test_reset_keeps_key(self):
        hasher = BLAKE2.BLAKE2B.new(key=b"key", digest_size=20)
        hasher.update(b"data")
        hasher.reset()
        self.assertEqual(
            hasher.digest(), BLAKE2.BLAKE2B.digest(b"", key=b"key", digest_size=20)
        )
