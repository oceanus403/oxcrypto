import unittest

from oxcrypto.oprf.oprf import OPRF

from .vectors import check_contract, check_vectors

# Vectors: RFC 9497 Appendix A (OPRF mode, all four suites), via voprf 0.6.0-pre.2
# src/tests/cfrg_vectors.rs.


class OprfTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, OPRF, "OPRF")

    def test_contract(self):
        check_contract(self, OPRF)
        self.assertFalse(hasattr(OPRF.P256_SHA256.generate(), "public_key"))
