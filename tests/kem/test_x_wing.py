import unittest

from oxcrypto import InvalidTag
from oxcrypto.kem.x_wing import X_WING, XWingPrivateKey, XWingPublicKey

from .vectors import check_implicit_rejection, check_key_contract, check_vectors

# Vectors: draft-connolly-cfrg-xwing-kem-09 Appendix C, as shipped in
# x-wing 0.1.1 tests/test-vectors.json.


class XWingTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, X_WING, "x_wing.json")

    def test_key_contract(self):
        sizes = (32, 1216, 1120, 32)
        check_key_contract(self, X_WING.X_WING, XWingPrivateKey, XWingPublicKey, sizes)
        check_implicit_rejection(self, X_WING.X_WING)

    def test_rejects_non_contributory_x25519_share(self):
        key = X_WING.X_WING.generate()
        ciphertext, _ = key.public_key().encapsulate()
        with self.assertRaises(InvalidTag):
            key.decapsulate(ciphertext[:-32] + bytes(32))
