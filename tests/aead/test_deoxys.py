# deoxys 0.2.1 tests/*.rs (Deoxys CAESAR submission vectors).
import unittest

from oxcrypto.aead.deoxys import DEOXYS

from .support import check, vectors

FILES = {
    "deoxys_i_128.json": DEOXYS.DEOXYS_I_128,
    "deoxys_i_256.json": DEOXYS.DEOXYS_I_256,
    "deoxys_ii_128.json": DEOXYS.DEOXYS_II_128,
    "deoxys_ii_256.json": DEOXYS.DEOXYS_II_256,
}


class DeoxysTests(unittest.TestCase):
    def test_vectors(self):
        for name, algorithm in FILES.items():
            for i, v in enumerate(vectors(name)):
                with self.subTest(file=name, index=i):
                    check(
                        self, algorithm, v["key"], v["nonce"], v["aad"],
                        v["plaintext"], v["ciphertext"], v["tag"], True,
                    )  # fmt: skip
