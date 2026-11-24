# xaes-256-gcm 0.1.0 tests/xaes256gcm.rs (C2SP XAES-256-GCM specification vectors).
# https://github.com/C2SP/C2SP/blob/main/XAES-256-GCM.md
import unittest

from oxcrypto.aead.xaes_256_gcm import XAES_256_GCM

from .support import check, vectors


class Xaes256GcmTests(unittest.TestCase):
    def test_vectors(self):
        for v in vectors("xaes_256_gcm.json"):
            check(
                self, XAES_256_GCM.XAES_256_GCM, v["key"], v["nonce"], v["aad"],
                v["plaintext"], v["ciphertext"], v["tag"], True,
            )  # fmt: skip
