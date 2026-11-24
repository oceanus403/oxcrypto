import unittest

from oxcrypto.stream.rabbit import RABBIT

from .vectors import check_forward_vectors, check_state_contract

# Vectors: RFC 4503 appendix A.1 (without IV setup) and A.2 (with IV setup).


class RabbitTests(unittest.TestCase):
    def test_vectors(self):
        check_forward_vectors(self, RABBIT, "rabbit.json")

    def test_state_contract(self):
        check_state_contract(self, RABBIT.RABBIT, bytes(range(16)), bytes(range(8)))
        check_state_contract(self, RABBIT.RABBIT_KEY_ONLY, bytes(range(16)), b"")
        self.assertFalse(hasattr(RABBIT.RABBIT.new(bytes(16), bytes(8)), "seek"))

    def test_key_only_rejects_nonce(self):
        with self.assertRaisesRegex(ValueError, "nonce must be empty"):
            RABBIT.RABBIT_KEY_ONLY.apply_keystream(bytes(16), bytes(8), b"")
        with self.assertRaisesRegex(ValueError, "key must be 16 bytes"):
            RABBIT.RABBIT_KEY_ONLY.new(bytes(15), b"")
