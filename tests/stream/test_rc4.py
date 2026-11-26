import unittest

from oxcrypto.stream.rc4 import RC4

from .vectors import check_forward_vectors, check_state_contract

# Vectors: RFC 6229 section 2 (all key lengths, both keys, all 18 offsets), via
# RustCrypto rc4 0.2.0 tests/lib.rs.


class Rc4Tests(unittest.TestCase):
    def test_vectors(self):
        check_forward_vectors(self, RC4, "rc4.json")

    def test_state_contract(self):
        check_state_contract(self, RC4.RC4, bytes(range(16)), b"")
        self.assertFalse(hasattr(RC4.RC4.from_bytes(bytes(16)).new(b""), "seek"))

    def test_key_lengths(self):
        for length in (1, 5, 256):
            with self.subTest(length=length):
                self.assertEqual(
                    len(RC4.RC4.from_bytes(bytes(length)).apply_keystream(b"", b"ab")),
                    2,
                )
        for length in (0, 257):
            with (
                self.subTest(length=length),
                self.assertRaisesRegex(ValueError, "invalid key length"),
            ):
                RC4.RC4.from_bytes(bytes(length)).new(b"")

    def test_rejects_nonce(self):
        with self.assertRaisesRegex(ValueError, "nonce must be empty"):
            RC4.RC4.from_bytes(bytes(16)).apply_keystream(b"\x00", b"")
