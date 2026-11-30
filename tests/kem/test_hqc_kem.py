import unittest

from oxcrypto.kem.hqc_kem import HQC, HQCPrivateKey, HQCPublicKey

from .vectors import check_implicit_rejection, check_key_contract, check_vectors

# Vectors: HQC reference implementation KATs hqc-1/3/5.rsp (count 0), as shipped in
# RustCrypto KEMs hqc-kem/kat. Private keys are the trailing 32-byte seed_kem of the
# KAT secret key.


class HqcTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, HQC, "hqc_kem.json")

    def test_key_contract(self):
        for algorithm, sizes in [
            (HQC.HQC_128, (32, 2241, 4433, 32)),
            (HQC.HQC_192, (32, 4514, 8978, 32)),
            (HQC.HQC_256, (32, 7237, 14421, 32)),
        ]:
            with self.subTest(algorithm=algorithm):
                check_key_contract(self, algorithm, HQCPrivateKey, HQCPublicKey, sizes)
                check_implicit_rejection(self, algorithm)
