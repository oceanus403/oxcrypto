# RFC 10032 Appendix A vectors (via aegis 0.9.22 src/test-vectors) for all six
# variants with 128- and 256-bit tags, plus Wycheproof aegis128L_test.json and
# aegis256_test.json (https://github.com/C2SP/wycheproof/tree/main/testvectors_v1).
import unittest

from oxcrypto.aead.aegis import AEGIS

from .support import check, check_wycheproof, vectors

RFC = {
    "aegis_128l_rfc.json": AEGIS.AEGIS128L,
    "aegis_128x2_rfc.json": AEGIS.AEGIS128X2,
    "aegis_128x4_rfc.json": AEGIS.AEGIS128X4,
    "aegis_256_rfc.json": AEGIS.AEGIS256,
    "aegis_256x2_rfc.json": AEGIS.AEGIS256X2,
    "aegis_256x4_rfc.json": AEGIS.AEGIS256X4,
}


class AegisTests(unittest.TestCase):
    def test_rfc10032_vectors(self):
        for name, algorithm in RFC.items():
            for v in vectors(name):
                for tag_length in (16, 32):
                    tag = v.get(f"tag{tag_length * 8}")
                    if tag is None:
                        continue
                    with self.subTest(file=name, name=v["name"], tag=tag_length):
                        check(
                            self, algorithm, v["key"], v["nonce"], v["ad"],
                            v.get("msg", ""), v["ct"], tag, v.get("valid", True),
                            tag_length=tag_length,
                        )  # fmt: skip

    def test_wycheproof(self):
        check_wycheproof(self, "aegis128l.json", {16: AEGIS.AEGIS128L}, tag_option=True)
        check_wycheproof(self, "aegis256.json", {32: AEGIS.AEGIS256}, tag_option=True)

    def test_tag_lengths(self):
        with self.assertRaises(ValueError):
            AEGIS.AEGIS128L.generate(tag_length=24)
        key = AEGIS.AEGIS256X4.generate(tag_length=32)
        self.assertEqual(len(key.encrypt(bytes(32), b"")), 32)
