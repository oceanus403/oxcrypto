import unittest

from oxcrypto import InvalidTag
from oxcrypto.kem.dhkem import DHKEM, DhKemPrivateKey, DhKemPublicKey

from .vectors import check_key_contract, check_vectors

# Vectors: RFC 9180 Appendix A.1.1, A.1.2, A.2.1 and A.2.2 (DHKEM(X25519, HKDF-SHA256),
# modes without sender authentication).


class DhKemTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, DHKEM, "dhkem.json")

    def test_key_contract(self):
        algorithm = DHKEM.X25519_HKDF_SHA256
        check_key_contract(
            self, algorithm, DhKemPrivateKey, DhKemPublicKey, (32, 32, 32, 32)
        )

    def test_rejects_all_zero_shared_secret(self):
        key = DHKEM.X25519_HKDF_SHA256.generate()
        with self.assertRaises(InvalidTag):
            key.decapsulate(bytes(32))

    def test_rejects_low_order_public_key(self):
        for point in (
            bytes(32),
            (1).to_bytes(32, "little"),
            bytes.fromhex(
                "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
            ),
        ):
            with self.assertRaises(ValueError):
                DHKEM.X25519_HKDF_SHA256.load_public_bytes(point)
