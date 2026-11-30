import unittest

from oxcrypto.kem.frodo_kem import FRODOKEM, FrodoKEMPrivateKey, FrodoKEMPublicKey

from .vectors import check_implicit_rejection, check_key_contract, check_vectors

# Vectors: FrodoKEM reference KATs PQCkemKAT_{19888,31296,43088}[_shake].rsp (count 0)
# for FrodoKEM and eFrodoKEM, as shipped in RustCrypto KEMs frodo-kem/tests.


class FrodoKemTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, FRODOKEM, "frodo_kem.json")

    def test_key_contract(self):
        for name, sizes in [
            ("640", (19888, 9616, 9752, 16)),
            ("976", (31296, 15632, 15792, 24)),
            ("1344", (43088, 21520, 21696, 32)),
        ]:
            for prefix, salt in [("FRODOKEM", 0), ("EFRODOKEM", 1)]:
                for mode in ("AES", "SHAKE"):
                    algorithm = getattr(FRODOKEM, f"{prefix}_{name}_{mode}")
                    private, public, ciphertext, secret = sizes
                    # eFrodoKEM omits the 2 * secret-length salt from the ciphertext.
                    expected = (private, public, ciphertext - salt * 2 * secret, secret)
                    with self.subTest(algorithm=algorithm):
                        check_key_contract(
                            self,
                            algorithm,
                            FrodoKEMPrivateKey,
                            FrodoKEMPublicKey,
                            expected,
                        )
                        check_implicit_rejection(self, algorithm)
