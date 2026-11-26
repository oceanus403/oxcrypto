import unittest

from oxcrypto.kem.ml_kem import ML_KEM, MlKemPrivateKey, MlKemPublicKey

from .vectors import check_implicit_rejection, check_key_contract, check_vectors, load

# Vectors: NIST ACVP-Server ML-KEM-keyGen-FIPS203 (seed d || z -> ek) and
# ML-KEM-encapDecap-FIPS203 encapsulationKeyCheck. ACVP encapsulation, decapsulation
# (expanded keys) and decapsulation key checks, plus libcrux-ml-kem differential
# tests, run in Rust: tests/ml_kem.rs.


class MlKemTests(unittest.TestCase):
    def test_vectors(self):
        check_vectors(self, ML_KEM, "ml_kem.json")

    def test_encapsulation_key_check(self):
        for vector in load("ml_kem_key_check.json"):
            algorithm = getattr(ML_KEM, vector["variant"])
            public = bytes.fromhex(vector["public_key_hex"])
            with self.subTest(source=vector["source"]):
                if vector["valid"]:
                    self.assertEqual(
                        algorithm.load_public_bytes(public).to_bytes(), public
                    )
                else:
                    with self.assertRaises(ValueError):
                        algorithm.load_public_bytes(public)

    def test_key_contract(self):
        for algorithm, sizes in [
            (ML_KEM.ML_KEM_512, (64, 800, 768, 32)),
            (ML_KEM.ML_KEM_768, (64, 1184, 1088, 32)),
            (ML_KEM.ML_KEM_1024, (64, 1568, 1568, 32)),
        ]:
            with self.subTest(algorithm=algorithm):
                check_key_contract(
                    self, algorithm, MlKemPrivateKey, MlKemPublicKey, sizes
                )
                check_implicit_rejection(self, algorithm)

    def test_parameter_sets_are_distinct(self):
        seed = bytes(range(64))
        key = ML_KEM.ML_KEM_512.load_private_bytes(seed)
        self.assertNotEqual(key, ML_KEM.ML_KEM_768.load_private_bytes(seed))
        ciphertext, _ = key.public_key().encapsulate()
        with self.assertRaises(ValueError):
            ML_KEM.ML_KEM_768.load_private_bytes(seed).decapsulate(ciphertext)
        self.assertEqual(repr(ML_KEM.ML_KEM_768), "ML_KEM.ML_KEM_768")
