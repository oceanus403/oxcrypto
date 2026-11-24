import unittest

from oxcrypto.oprf.poprf import POPRF

from .vectors import check_contract, check_vectors, check_verifiable

# Vectors: RFC 9497 Appendix A (POPRF mode, all four suites, including the
# batch-size-2 elements evaluated one at a time), via voprf 0.6.0-pre.2
# src/tests/cfrg_vectors.rs.


class PoprfTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, POPRF, "POPRF")

    def test_contract(self):
        check_contract(self, POPRF, info=b"info")

    def test_verifiable(self):
        check_verifiable(self, POPRF, info=b"info")

    def test_info(self):
        algorithm = POPRF.RISTRETTO255_SHA512
        key = algorithm.generate()
        self.assertNotEqual(key.evaluate(b"x"), key.evaluate(b"x", info=b"a"))
        self.assertEqual(key.evaluate(b"x"), key.evaluate(b"x", info=b""))
        client = algorithm.blind(b"x")
        evaluated, proof = key.blind_evaluate(client.blinded_element, info=b"a")
        with self.assertRaisesRegex(ValueError, "proof did not verify"):
            client.finalize(evaluated, proof, key.public_key(), info=b"b")
        with self.assertRaisesRegex(ValueError, "at most 65535 bytes"):
            key.evaluate(b"x", info=bytes(65536))
        with self.assertRaises(TypeError):
            key.evaluate(b"x", b"a")
        with self.assertRaises(TypeError):
            key.evaluate(b"x", info="a")
