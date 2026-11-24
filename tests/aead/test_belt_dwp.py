# belt-dwp 0.1.1 tests/belt.rs (STB 34.101.31-2020 appendix vectors).
import unittest

from oxcrypto.aead.belt_dwp import BELT_DWP

from .support import check, vectors


class BeltDwpTests(unittest.TestCase):
    def test_vectors(self):
        for v in vectors("belt_dwp.json"):
            check(
                self, BELT_DWP.BELT_DWP, v["key"], v["nonce"], v["aad"],
                v["plaintext"], v["ciphertext"], v["tag"], True,
            )  # fmt: skip
