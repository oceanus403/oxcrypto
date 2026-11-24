# RFC 7253 Appendix A sample results (AES-128, 96-bit nonce, 128-bit tag).
# https://www.rfc-editor.org/rfc/rfc7253#appendix-A
import unittest

from oxcrypto.aead.ocb3 import AES_OCB3

from .support import check, vectors


class AesOcb3Tests(unittest.TestCase):
    def test_rfc7253_vectors(self):
        for v in vectors("ocb3.json"):
            with self.subTest(nonce=v["nonce"]):
                sealed = v["ciphertext"]
                check(
                    self, AES_OCB3.AES128, v["key"], v["nonce"], v["aad"],
                    v["plaintext"], sealed[:-32], sealed[-32:], True,
                )  # fmt: skip

    def test_rfc7253_96_bit_tag(self):
        # RFC 7253 Appendix A, 96-bit tag example.
        sealed = AES_OCB3.AES128.encrypt(
            bytes.fromhex("0F0E0D0C0B0A09080706050403020100"),
            bytes.fromhex("BBAA9988776655443322110D"),
            bytes(range(40)),
            associated_data=bytes(range(40)),
            tag_length=12,
        )
        self.assertEqual(
            sealed.hex().upper(),
            "1792A4E31E0755FB03E31B22116E6C2DDF9EFD6E33D536F1"
            "A0124B0A55BAE884ED93481529C76B6AD0C515F4D1CDD4FD"
            "AC4F02AA",
        )

    def test_tag_lengths(self):
        for tag_length in (8, 12, 16):
            key = AES_OCB3.AES256.generate(tag_length=tag_length)
            self.assertEqual(len(key.encrypt(bytes(12), b"")), tag_length)
        with self.assertRaises(ValueError):
            AES_OCB3.AES128.generate(tag_length=10)
