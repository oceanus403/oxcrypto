import unittest

from oxcrypto.stream.salsa20 import SALSA, SalsaCipher

from .vectors import check_seek_contract, check_seekable_vectors, check_state_contract

# Vectors: ECRYPT eSTREAM Salsa20 verified.test-vectors with 256-bit keys
# (das-labor/legacy arm-crypto-lib testvectors/salsa20-256.64-verified.test-vectors);
# Crypto++ TestVectors/salsa.txt (ECRYPT set 3/6 vectors, 32-bit counter boundary from
# the ECRYPT reference code, XSalsa20 from NaCl 20090308); RustCrypto salsa20 0.11.0
# tests/mod.rs. Published Salsa20/8 and Salsa20/12 vectors use 128-bit keys only, and
# none exist for XSalsa8/12; they are covered by the contract tests.

KEY = bytes(range(32))


class SalsaTests(unittest.TestCase):
    def test_vectors(self):
        check_seekable_vectors(self, SALSA, "salsa20.json")

    def test_state_contract(self):
        for algorithm, nonce_size in [
            (SALSA.SALSA8, 8),
            (SALSA.SALSA12, 8),
            (SALSA.SALSA20, 8),
            (SALSA.XSALSA8, 24),
            (SALSA.XSALSA12, 24),
            (SALSA.XSALSA20, 24),
        ]:
            with self.subTest(algorithm=algorithm):
                nonce = bytes(range(1, nonce_size + 1))
                check_state_contract(self, algorithm, KEY, nonce)
                self.assertIsInstance(algorithm.from_bytes(KEY).new(nonce), SalsaCipher)
                check_seek_contract(self, algorithm, KEY, nonce, 2**64 - 1)

    def test_variants_differ(self):
        nonce = bytes(8)
        outputs = {
            algorithm.from_bytes(KEY).apply_keystream(nonce, bytes(64))
            for algorithm in (SALSA.SALSA8, SALSA.SALSA12, SALSA.SALSA20)
        }
        self.assertEqual(len(outputs), 3)
