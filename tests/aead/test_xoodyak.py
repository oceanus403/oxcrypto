# NIST LWC finalist package, Implementations/crypto_aead/xoodyakround3/
# LWC_AEAD_KAT_128_128.txt (https://csrc.nist.gov/projects/lightweight-cryptography).
import unittest

from oxcrypto.aead.xoodyak import XOODYAK

from .support import check, vectors


class XoodyakTests(unittest.TestCase):
    def test_lwc_kat(self):
        for v in vectors("xoodyak.json"):
            if not v["plaintext"]:
                continue
            with self.subTest(count=v["count"]):
                sealed = v["ciphertext"]
                check(
                    self, XOODYAK.XOODYAK, v["key"], v["nonce"], v["aad"],
                    v["plaintext"], sealed[:-32], sealed[-32:], True,
                )  # fmt: skip

    def test_empty_plaintext_rejected(self):
        # xoodyak 0.8.5 does not match the KATs for empty plaintexts.
        with self.assertRaises(ValueError):
            XOODYAK.XOODYAK.encrypt(bytes(16), bytes(16), b"")
