import unittest

from oxcrypto.oprf.voprf import VOPRF

from .vectors import check_contract, check_vectors, check_verifiable

# Vectors: RFC 9497 Appendix A (VOPRF mode, all four suites, including the
# batch-size-2 elements evaluated one at a time), via voprf 0.6.0-pre.2
# src/tests/cfrg_vectors.rs.


class VoprfTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, VOPRF, "VOPRF")

    def test_contract(self):
        check_contract(self, VOPRF)

    def test_verifiable(self):
        check_verifiable(self, VOPRF)
