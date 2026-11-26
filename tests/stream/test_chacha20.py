import unittest

from oxcrypto.stream.chacha20 import CHACHA, ChaChaCipher

from .vectors import check_seek_contract, check_seekable_vectors, check_state_contract

# Vectors: RFC 8439 section 2.4.2 and draft-irtf-cfrg-xchacha-03 appendix A.2;
# draft-strombergson-chacha-test-vectors and D. J. Bernstein's ChaCha reference
# code (32-bit counter boundary) via Crypto++ TestVectors/chacha.txt and xchacha.txt;
# RustCrypto chacha20 0.10.2 tests/kats.rs. Original-ChaCha vectors with a 64-bit
# nonce N also check the RFC 8439 variants with the 96-bit nonce 00000000 || N.
# No published vectors exist for XChaCha8/12; they are covered by the contract tests.

KEY = bytes(range(32))


class ChaChaTests(unittest.TestCase):
    def test_vectors(self):
        check_seekable_vectors(self, CHACHA, "chacha20.json")

    def test_state_contract(self):
        for algorithm, nonce_size in [
            (CHACHA.CHACHA8, 12),
            (CHACHA.CHACHA12, 12),
            (CHACHA.CHACHA20, 12),
            (CHACHA.XCHACHA8, 24),
            (CHACHA.XCHACHA12, 24),
            (CHACHA.XCHACHA20, 24),
            (CHACHA.CHACHA20_LEGACY, 8),
        ]:
            with self.subTest(algorithm=algorithm):
                nonce = bytes(range(1, nonce_size + 1))
                check_state_contract(self, algorithm, KEY, nonce)
                self.assertIsInstance(
                    algorithm.from_bytes(KEY).new(nonce), ChaChaCipher
                )
                max_blocks = (
                    2**64 - 1 if algorithm == CHACHA.CHACHA20_LEGACY else 2**32 - 1
                )
                check_seek_contract(self, algorithm, KEY, nonce, max_blocks)

    def test_variants_differ(self):
        nonce = bytes(12)
        outputs = {
            algorithm.from_bytes(KEY).apply_keystream(nonce, bytes(64))
            for algorithm in (CHACHA.CHACHA8, CHACHA.CHACHA12, CHACHA.CHACHA20)
        }
        self.assertEqual(len(outputs), 3)
        self.assertEqual(CHACHA.CHACHA20, CHACHA.CHACHA20)
        self.assertNotEqual(CHACHA.CHACHA20, CHACHA.XCHACHA20)
