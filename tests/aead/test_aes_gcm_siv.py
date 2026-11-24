# Wycheproof aes_gcm_siv_test.json (RFC 8452).
# https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
import unittest

from oxcrypto.aead.aes_gcm_siv import AES_GCM_SIV

from .support import check_wycheproof


class AesGcmSivTests(unittest.TestCase):
    def test_wycheproof(self):
        check_wycheproof(
            self,
            "aes_gcm_siv.json",
            {16: AES_GCM_SIV.AES128, 32: AES_GCM_SIV.AES256},
        )
