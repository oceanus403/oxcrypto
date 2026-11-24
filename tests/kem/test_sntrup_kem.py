import unittest

from oxcrypto.kem.sntrup_kem import SNTRUP, SntrupPrivateKey, SntrupPublicKey

from .vectors import check_implicit_rejection, check_key_contract, check_vectors

# Vectors: draft-josefsson-ntruprime-streamlined-00 sntrup761 KATs, as shipped in
# sntrup-kem 0.1.0-rc.0 tests/data. No published vectors are bundled for the other
# parameter sets; they are covered by the contract tests.


class SntrupTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, SNTRUP, "sntrup_kem.json")

    def test_key_contract(self):
        for algorithm, sizes in [
            (SNTRUP.SNTRUP653, (1518, 994, 897, 32)),
            (SNTRUP.SNTRUP761, (1763, 1158, 1039, 32)),
            (SNTRUP.SNTRUP857, (1999, 1322, 1184, 32)),
            (SNTRUP.SNTRUP953, (2254, 1505, 1349, 32)),
            (SNTRUP.SNTRUP1013, (2417, 1623, 1455, 32)),
            (SNTRUP.SNTRUP1277, (3059, 2067, 1847, 32)),
        ]:
            with self.subTest(algorithm=algorithm):
                check_key_contract(
                    self, algorithm, SntrupPrivateKey, SntrupPublicKey, sizes
                )
                check_implicit_rejection(self, algorithm)
