# Wycheproof aes_ccm_test.json (7 to 13 byte nonces, 4 to 16 byte even tags).
# https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
import unittest

from oxcrypto.aead.ccm import AES_CCM

from .support import check_wycheproof


class AesCcmTests(unittest.TestCase):
    def test_wycheproof(self):
        check_wycheproof(
            self,
            "aes_ccm.json",
            {16: AES_CCM.AES128, 24: AES_CCM.AES192, 32: AES_CCM.AES256},
            tag_option=True,
        )

    def test_all_sizes(self):
        key = bytes(16)
        for tag_length in range(4, 17, 2):
            for nonce_length in range(7, 14):
                with self.subTest(tag=tag_length, nonce=nonce_length):
                    nonce = bytes(nonce_length)
                    sealed = AES_CCM.AES128.encrypt(
                        key, nonce, b"abc", tag_length=tag_length
                    )
                    self.assertEqual(len(sealed), 3 + tag_length)
                    self.assertEqual(
                        AES_CCM.AES128.decrypt(
                            key, nonce, sealed, tag_length=tag_length
                        ),
                        b"abc",
                    )

    def test_invalid_sizes(self):
        for tag_length in (0, 3, 5, 17, 32):
            with self.assertRaises(ValueError):
                AES_CCM.AES128.generate(tag_length=tag_length)
        for nonce_length in (6, 14):
            with self.assertRaises(ValueError):
                AES_CCM.AES128.encrypt(bytes(16), bytes(nonce_length), b"")
        key = AES_CCM.AES256.generate(tag_length=8)
        self.assertEqual(key.tag_length, 8)
        with self.assertRaises(ValueError):
            key.decrypt_detached(bytes(13), b"", bytes(16))
