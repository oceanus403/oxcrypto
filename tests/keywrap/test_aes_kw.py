import json
import unittest
from pathlib import Path

from oxcrypto import InvalidTag
from oxcrypto.cipher.aes import AES
from oxcrypto.cipher.hazmat import encrypt_block
from oxcrypto.keywrap.aes_kw import AES_KW

# RFC 3394 section 4, RFC 5649 section 6 and NIST CAVP KWP vectors, as used by
# the RustCrypto `aes-kw` crate.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "keywrap" / "aes_kw.json"


class AesKwTests(unittest.TestCase):
    def test_vectors(self):
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        self.assertEqual(len({v["variant"] for v in vectors}), 6)
        for vector in vectors:
            kw = getattr(AES_KW, vector["variant"])
            kek, key = bytes.fromhex(vector["kek"]), bytes.fromhex(vector["key"])
            wrapped = bytes.fromhex(vector["wrapped"])
            with self.subTest(variant=kw, key=vector["key"]):
                self.assertEqual(kw.wrap(kek, key), wrapped)
                self.assertEqual(kw.unwrap(kek, wrapped), key)

    def test_tampering_raises_invalid_tag(self):
        kek = bytes(range(16))
        for kw in (AES_KW.KW_AES128, AES_KW.KWP_AES128):
            wrapped = bytearray(kw.wrap(kek, bytes(24)))
            wrapped[-1] ^= 1
            with self.subTest(kw=kw):
                with self.assertRaises(InvalidTag):
                    kw.unwrap(kek, bytes(wrapped))
                with self.assertRaises(InvalidTag):
                    kw.unwrap(bytes(16), kw.wrap(kek, bytes(24)))

    def test_kwp_pads_any_length(self):
        kek = bytes(range(32))
        for length in (1, 7, 8, 9, 20):
            key = bytes(range(length))
            wrapped = AES_KW.KWP_AES256.wrap(kek, key)
            self.assertEqual(len(wrapped), max(16, -(-length // 8) * 8 + 8))
            self.assertEqual(AES_KW.KWP_AES256.unwrap(kek, wrapped), key)

    def test_rejects_keys_below_sp800_38f_minimum(self):
        kek = bytes(16)
        with self.assertRaises(ValueError):
            AES_KW.KW_AES128.wrap(kek, bytes(8))
        with self.assertRaises(ValueError):
            AES_KW.KWP_AES128.wrap(kek, b"")
        # The bare RFC 3394 IV would otherwise unwrap to an empty key without the KEK.
        with self.assertRaises(InvalidTag):
            AES_KW.KW_AES128.unwrap(kek, bytes.fromhex("a6a6a6a6a6a6a6a6"))
        forged = encrypt_block(
            AES.AES128.from_bytes(kek), bytes.fromhex("a65959a600000000") + bytes(8)
        )
        with self.assertRaises(InvalidTag):
            AES_KW.KWP_AES128.unwrap(kek, forged)

    def test_invalid_lengths(self):
        kek = bytes(16)
        with self.assertRaises(ValueError):
            AES_KW.KW_AES128.wrap(bytes(15), bytes(16))
        with self.assertRaises(ValueError):
            AES_KW.KW_AES192.wrap(kek, bytes(16))
        with self.assertRaises(ValueError):
            AES_KW.KW_AES128.wrap(kek, bytes(15))
        with self.assertRaises(InvalidTag):
            AES_KW.KW_AES128.unwrap(kek, bytes(23))
        with self.assertRaises(InvalidTag):
            AES_KW.KW_AES128.unwrap_secret(kek, bytes(23))
        with self.assertRaises(ValueError) as invalid_kek:
            AES_KW.KW_AES128.unwrap(bytes(15), bytes(24))
        self.assertIs(type(invalid_kek.exception), ValueError)
        with self.assertRaises(TypeError):
            AES_KW.KW_AES128.wrap(kek, "key")
