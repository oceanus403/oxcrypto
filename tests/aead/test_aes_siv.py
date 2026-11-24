# CMAC-SIV: Wycheproof aead_aes_siv_cmac_test.json (RFC 5297 AEAD
# interface, 128-bit nonce, 256- and 512-bit keys).
# PMAC-SIV: aes-siv 0.8.0 tests/aead.rs (miscreant vectors).
import unittest

from oxcrypto.aead.aes_siv import AES_SIV

from .support import check, check_wycheproof, vectors


class AesSivTests(unittest.TestCase):
    def test_cmac_wycheproof(self):
        check_wycheproof(
            self,
            "aes_siv_cmac.json",
            {32: AES_SIV.AES128_CMAC, 64: AES_SIV.AES256_CMAC},
            prefix=True,
        )

    def test_pmac_vectors(self):
        for v in vectors("aes_siv_pmac.json"):
            sealed = v["ciphertext"]
            check(
                self, AES_SIV.AES128_PMAC, v["key"], v["nonce"], v["aad"],
                v["plaintext"], sealed[32:], sealed[:32], True, prefix=True,
            )  # fmt: skip

    def test_tag_is_prefix(self):
        key = AES_SIV.AES256_PMAC.generate()
        sealed = key.encrypt(bytes(16), b"data")
        ct, tag = key.encrypt_detached(bytes(16), b"data")
        self.assertEqual(sealed, tag + ct)
