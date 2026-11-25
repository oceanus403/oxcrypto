import importlib
import pkgutil
import unittest

import oxcrypto.hash
from oxcrypto.hash import Hasher


def variants():
    for module in pkgutil.iter_modules(oxcrypto.hash.__path__):
        if module.name.startswith("_"):
            continue
        selector = getattr(
            importlib.import_module(f"oxcrypto.hash.{module.name}"), module.name.upper()
        )
        if not hasattr(selector, "digest"):
            continue  # Bao is a tree encoding, not a fixed-output digest.
        for name in dir(selector):
            value = getattr(selector, name)
            if isinstance(value, selector):
                yield module.name, name, value


VARIANTS = list(variants())
# Families whose RustCrypto crate implements AssociatedOid for every variant.
OID_FAMILIES = {
    "bash_hash",
    "belt_hash",
    "md2",
    "md4",
    "md5",
    "sha1",
    "sha1_checked",
    "sha2",
    "sha3",
    "sm3",
    "streebog",
}
OID_VARIANTS = {"RIPEMD128", "RIPEMD160", "RIPEMD256", "GOST94_CRYPTO_PRO", "GOST94_UA"}
KNOWN_OIDS = {
    "SHA256": "2.16.840.1.101.3.4.2.1",
    "SHA512_256": "2.16.840.1.101.3.4.2.6",
    "SHA3_256": "2.16.840.1.101.3.4.2.8",
    "MD5": "1.2.840.113549.2.5",
    "SHA1": "1.3.14.3.2.26",
    "RIPEMD160": "1.3.36.3.2.1",
    "SM3": "1.2.156.10197.1.401",
    "STREEBOG256": "1.2.643.7.1.1.2.2",
}


class HasherTests(unittest.TestCase):
    def test_every_variant_has_a_hasher(self):
        self.assertGreaterEqual(len(VARIANTS), 70)
        message = bytes(range(256)) * 3
        for family, name, algorithm in VARIANTS:
            with self.subTest(variant=name):
                expected = algorithm.digest(message)
                hasher = algorithm.new()
                self.assertIsInstance(hasher, Hasher)
                self.assertEqual(hasher.name, name)
                self.assertEqual(hasher.digest_size, len(expected))
                self.assertGreater(hasher.block_size, 0)
                empty = hasher.digest()
                hasher.update(message[:100])
                fork = hasher.copy()
                hasher.update(message[100:])
                self.assertEqual(hasher.digest(), expected)
                self.assertEqual(hasher.digest(), expected)
                fork.update(message[100:200])
                self.assertEqual(fork.digest(), algorithm.digest(message[:200]))
                self.assertEqual(hasher.digest(), expected)
                hasher.reset()
                self.assertEqual(hasher.digest(), empty)
                has_oid = family in OID_FAMILIES or name in OID_VARIANTS
                self.assertEqual(hasher.oid is not None, has_oid)
                if name in KNOWN_OIDS:
                    self.assertEqual(hasher.oid, KNOWN_OIDS[name])

    def test_update_rejects_non_bytes(self):
        hasher = VARIANTS[0][2].new()
        for value in ("text", bytearray(b"x"), memoryview(b"x"), None):
            with self.subTest(value=type(value)), self.assertRaises(TypeError):
                hasher.update(value)

    def test_update_is_positional_only(self):
        with self.assertRaises(TypeError):
            VARIANTS[0][2].new().update(data=b"x")

    def test_new_takes_no_positional_arguments(self):
        with self.assertRaises(TypeError):
            VARIANTS[0][2].new(32)
