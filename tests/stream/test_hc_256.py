import unittest

from oxcrypto.stream.hc_256 import HC256

from .vectors import check_forward_vectors, check_state_contract

# Vectors: HC-256 specification (Hongjun Wu, FSE 2004) via RustCrypto hc-256 0.6.0
# tests/mod.rs.


class Hc256Tests(unittest.TestCase):
    def test_vectors(self):
        check_forward_vectors(self, HC256, "hc_256.json")

    def test_state_contract(self):
        check_state_contract(self, HC256.HC256, bytes(range(32)), bytes(range(32)))
        self.assertFalse(
            hasattr(HC256.HC256.from_bytes(bytes(32)).new(bytes(32)), "seek")
        )
