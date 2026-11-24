import importlib
import json
import unittest
from pathlib import Path

from oxcrypto.cipher import Padding
from oxcrypto.cipher.aes import AES
from oxcrypto.cipher.hazmat import ECB, decrypt_block, encrypt_block

# Known-answer vectors from each cipher's specification, as used by RustCrypto
# block-ciphers; the source of every vector is recorded in the data file.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "cipher" / "block_ciphers.json"
SELECTORS = {
    "aes": "AES",
    "aria": "ARIA",
    "belt_block": "BELT_BLOCK",
    "blowfish": "BLOWFISH",
    "camellia": "CAMELLIA",
    "cast5": "CAST5",
    "cast6": "CAST6",
    "des": "DES",
    "gift": "GIFT",
    "idea": "IDEA",
    "kuznyechik": "KUZNYECHIK",
    "magma": "MAGMA",
    "rc2": "RC2",
    "rc5": "RC5",
    "rc6": "RC6",
    "serpent": "SERPENT",
    "sm4": "SM4",
    "speck": "SPECK",
    "threefish": "THREEFISH",
    "twofish": "TWOFISH",
    "xtea": "XTEA",
}


def selector(module):
    name = SELECTORS[module]
    return getattr(importlib.import_module(f"oxcrypto.cipher.{module}"), name)


def all_ciphers():
    for module in SELECTORS:
        cls = selector(module)
        for name in dir(cls):
            if name.isupper():
                yield getattr(cls, name)


class BlockCipherTests(unittest.TestCase):
    def test_known_answer_vectors(self):
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        self.assertEqual({v["module"] for v in vectors}, set(SELECTORS))
        for vector in vectors:
            cipher = getattr(selector(vector["module"]), vector["variant"])
            key = bytes.fromhex(vector["key"])
            plaintext = bytes.fromhex(vector["plaintext"])
            ciphertext = bytes.fromhex(vector["ciphertext"])
            with self.subTest(cipher=cipher, key=vector["key"]):
                self.assertEqual(len(plaintext), cipher.block_size)
                self.assertEqual(
                    encrypt_block(key, plaintext, cipher=cipher), ciphertext
                )
                self.assertEqual(
                    decrypt_block(key, ciphertext, cipher=cipher), plaintext
                )
                self.assertEqual(
                    ECB.ECB.encrypt(
                        key, plaintext, cipher=cipher, padding=Padding.NONE
                    ),
                    ciphertext,
                )

    def test_every_cipher_round_trips(self):
        for cipher in all_ciphers():
            with self.subTest(cipher=cipher):
                key = cipher.generate_key()
                self.assertNotEqual(key, cipher.generate_key())
                block = bytes(range(cipher.block_size))
                ciphertext = encrypt_block(key, block, cipher=cipher)
                self.assertNotEqual(ciphertext, block)
                self.assertEqual(decrypt_block(key, ciphertext, cipher=cipher), block)

    def test_selector_sizes(self):
        self.assertEqual((AES.AES128.key_size, AES.AES128.block_size), (16, 16))
        self.assertEqual(AES.AES256.key_size, 32)
        self.assertEqual(repr(AES.AES192), "AES.AES192")

    def test_invalid_lengths(self):
        with self.assertRaises(ValueError):
            encrypt_block(bytes(15), bytes(16), cipher=AES.AES128)
        with self.assertRaises(ValueError):
            encrypt_block(bytes(16), bytes(15), cipher=AES.AES128)
        with self.assertRaises(ValueError):
            decrypt_block(bytes(16), bytes(17), cipher=AES.AES128)

    def test_requires_bytes_and_selector(self):
        with self.assertRaises(TypeError):
            encrypt_block("key", bytes(16), cipher=AES.AES128)
        with self.assertRaises(TypeError):
            encrypt_block(bytes(16), bytes(16), cipher="AES128")
        with self.assertRaises(TypeError):
            encrypt_block(bytes(16), bytes(16), AES.AES128)
