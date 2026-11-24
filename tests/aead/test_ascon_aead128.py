# Wycheproof ascon_sp800_232_aead128_test.json (NIST SP 800-232).
# https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
import unittest

from oxcrypto.aead.ascon_aead128 import ASCON_AEAD128

from .support import check_wycheproof


class AsconAead128Tests(unittest.TestCase):
    def test_wycheproof(self):
        check_wycheproof(
            self,
            "ascon_aead128.json",
            {16: ASCON_AEAD128.ASCON_AEAD128},
        )
