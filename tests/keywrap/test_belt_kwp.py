import json
import unittest
from pathlib import Path

from oxcrypto import InvalidTag
from oxcrypto.keywrap.belt_kwp import BELT_KWP

# STB 34.101.31-2020 tables A.21 and A.22, as used by the RustCrypto `belt-kwp` crate.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "keywrap" / "belt_kwp.json"
KW = BELT_KWP.BELT_KWP


class BeltKwpTests(unittest.TestCase):
    def test_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            kek, key = bytes.fromhex(vector["kek"]), bytes.fromhex(vector["key"])
            header, wrapped = (
                bytes.fromhex(vector["header"]),
                bytes.fromhex(vector["wrapped"]),
            )
            with self.subTest(source=vector["source"]):
                self.assertEqual(KW.wrap(kek, key, header=header), wrapped)
                self.assertEqual(KW.unwrap(kek, wrapped, header=header), key)

    def test_default_header_is_zero(self):
        kek, key = bytes(range(32)), bytes(range(20))
        self.assertEqual(KW.wrap(kek, key), KW.wrap(kek, key, header=bytes(16)))
        self.assertEqual(KW.unwrap(kek, KW.wrap(kek, key)), key)

    def test_wrong_header_or_tampering_raises_invalid_tag(self):
        kek, key = bytes(range(32)), bytes(range(32))
        wrapped = KW.wrap(kek, key)
        with self.assertRaises(InvalidTag):
            KW.unwrap(kek, wrapped, header=b"\x01" + bytes(15))
        with self.assertRaises(InvalidTag):
            KW.unwrap(kek, wrapped[:-1] + bytes([wrapped[-1] ^ 1]))

    def test_invalid_lengths(self):
        kek = bytes(32)
        with self.assertRaises(ValueError):
            KW.wrap(bytes(16), bytes(32))
        with self.assertRaises(ValueError):
            KW.wrap(kek, bytes(15))
        with self.assertRaises(ValueError):
            KW.wrap(kek, bytes(32), header=bytes(15))
        with self.assertRaises(InvalidTag):
            KW.unwrap(kek, bytes(31))
        with self.assertRaises(InvalidTag):
            KW.unwrap_secret(kek, bytes(31))
        with self.assertRaises(ValueError) as invalid_header:
            KW.unwrap(kek, bytes(32), header=bytes(15))
        self.assertIs(type(invalid_header.exception), ValueError)
        with self.assertRaises(TypeError):
            KW.wrap(kek, bytes(32), bytes(16))
