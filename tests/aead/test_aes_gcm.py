# Wycheproof aes_gcm_test.json (96-bit IV, 128-bit tag groups).
# https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
import unittest

from oxcrypto.aead.aes_gcm import AES_GCM

from .support import check_wycheproof


class AesGcmTests(unittest.TestCase):
    def test_wycheproof(self):
        check_wycheproof(
            self,
            "aes_gcm.json",
            {16: AES_GCM.AES128, 24: AES_GCM.AES192, 32: AES_GCM.AES256},
        )
