import json
import unittest
from pathlib import Path

from oxcrypto.cipher.ff1 import FF1

# NIST SP 800-38G FF1 samples 1-9 (FF1samples.pdf), as used by the `fpe` crate.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "cipher" / "ff1.json"


class FF1Tests(unittest.TestCase):
    def test_nist_samples(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            ff1 = getattr(FF1, vector["variant"])
            key = bytes.fromhex(vector["key"])
            options = {
                "radix": vector["radix"],
                "tweak": bytes.fromhex(vector["tweak"]),
            }
            with self.subTest(source=vector["source"]):
                self.assertEqual(
                    ff1.encrypt(key, vector["plaintext"], **options),
                    vector["ciphertext"],
                )
                self.assertEqual(
                    ff1.decrypt(key, vector["ciphertext"], **options),
                    vector["plaintext"],
                )

    def test_default_tweak_is_empty(self):
        key = bytes(16)
        numerals = [1, 2, 3, 4, 5, 6]
        self.assertEqual(
            FF1.AES128.encrypt(key, numerals, radix=10),
            FF1.AES128.encrypt(key, numerals, radix=10, tweak=b""),
        )

    def test_invalid_input(self):
        key = bytes(16)
        with self.assertRaises(ValueError):
            FF1.AES128.encrypt(bytes(15), [1, 2, 3, 4, 5, 6], radix=10)
        with self.assertRaises(ValueError):
            FF1.AES256.encrypt(key, [1, 2, 3, 4, 5, 6], radix=10)
        with self.assertRaises(ValueError):
            FF1.AES128.encrypt(key, [1, 2, 3, 4, 5, 10], radix=10)
        with self.assertRaises(ValueError):
            FF1.AES128.encrypt(key, [1, 2, 3, 4, 5, 6], radix=1)
        with self.assertRaises(ValueError):
            FF1.AES128.encrypt(key, [1], radix=10)
        with self.assertRaises(TypeError):
            FF1.AES128.encrypt(key, [1, 2, 3, 4, 5, 6], 10)
