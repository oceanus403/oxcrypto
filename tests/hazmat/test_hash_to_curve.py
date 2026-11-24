import json
import unittest
from pathlib import Path

from oxcrypto.hazmat.curve.hash_to_curve import HASH_TO_CURVE

# Vectors: RFC 9380 appendix J (cfrg/draft-irtf-cfrg-hash-to-curve poc/vectors).

DATA = Path(__file__).resolve().parents[1] / "data" / "hazmat"
SIZES = {"P256": 32, "P384": 48, "P521": 66, "SECP256K1": 32}


class HashToCurveTests(unittest.TestCase):
    def test_rfc9380_vectors(self):
        suites = json.loads((DATA / "hash_to_curve.json").read_text(encoding="utf-8"))
        for suite in suites:
            algorithm = getattr(HASH_TO_CURVE, suite["suite"])
            size = SIZES[suite["suite"].split("_")[0]]
            method = algorithm.hash if suite["mode"] == "RO" else algorithm.encode
            dst = suite["dst"].encode()
            for msg, x, y in suite["vectors"]:
                with self.subTest(suite=suite["suite"], mode=suite["mode"], msg=msg):
                    x, y = (int(v, 16).to_bytes(size, "big") for v in (x, y))
                    self.assertEqual(method(msg.encode(), dst=dst), b"\x04" + x + y)
                    prefix = bytes([2 + (y[-1] & 1)])
                    self.assertEqual(
                        method(msg.encode(), dst=dst, compressed=True), prefix + x
                    )

    def test_invalid(self):
        with self.assertRaises(ValueError):
            HASH_TO_CURVE.P256_XMD_SHA256_SSWU.hash(b"msg", dst=b"")
        # RFC 9380 section 5.3.3 hashes oversize DSTs instead of rejecting them.
        self.assertEqual(
            len(HASH_TO_CURVE.P256_XMD_SHA256_SSWU.hash(b"msg", dst=bytes(256))), 65
        )
        with self.assertRaises(TypeError):
            HASH_TO_CURVE.P256_XMD_SHA256_SSWU.hash("msg", dst=b"dst")
        with self.assertRaises(TypeError):
            HASH_TO_CURVE.P256_XMD_SHA256_SSWU.hash(b"msg")


if __name__ == "__main__":
    unittest.main()
