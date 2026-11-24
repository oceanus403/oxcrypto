# Wycheproof chacha20_poly1305_test.json (96-bit nonce groups) and
# xchacha20_poly1305_test.json (192-bit nonce groups).
# https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
# The reduced-round variants have no published vectors and are round-trip tested.
import unittest

from oxcrypto.aead.chacha20poly1305 import CHACHA20_POLY1305

from .support import check_wycheproof


class ChaCha20Poly1305Tests(unittest.TestCase):
    def test_wycheproof(self):
        check_wycheproof(
            self, "chacha20_poly1305.json", {32: CHACHA20_POLY1305.CHACHA20}
        )

    def test_xchacha_wycheproof(self):
        check_wycheproof(
            self, "xchacha20_poly1305.json", {32: CHACHA20_POLY1305.XCHACHA20}
        )

    def test_reduced_rounds_differ(self):
        key = bytes(32)
        outputs = {
            CHACHA20_POLY1305.CHACHA20.encrypt(key, bytes(12), b"x"),
            CHACHA20_POLY1305.CHACHA12.encrypt(key, bytes(12), b"x"),
            CHACHA20_POLY1305.CHACHA8.encrypt(key, bytes(12), b"x"),
            CHACHA20_POLY1305.XCHACHA12.encrypt(key, bytes(24), b"x"),
            CHACHA20_POLY1305.XCHACHA8.encrypt(key, bytes(24), b"x"),
        }
        self.assertEqual(len(outputs), 5)
