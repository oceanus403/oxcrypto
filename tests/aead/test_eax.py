# Wycheproof aes_eax_test.json (128-bit nonce groups).
# https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
import unittest

from oxcrypto.aead.eax import EAX

from .support import check_wycheproof


class EaxTests(unittest.TestCase):
    def test_wycheproof(self):
        check_wycheproof(
            self,
            "eax.json",
            {16: EAX.AES128, 24: EAX.AES192, 32: EAX.AES256},
            tag_option=True,
        )

    def test_tag_lengths(self):
        for tag_length in range(4, 17):
            sealed = EAX.AES128.encrypt(
                bytes(16), bytes(16), b"x", tag_length=tag_length
            )
            self.assertEqual(len(sealed), 1 + tag_length)
        for tag_length in (3, 17):
            with self.assertRaises(ValueError):
                EAX.AES128.encrypt(bytes(16), bytes(16), b"x", tag_length=tag_length)
