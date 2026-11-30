import base64
import json
import unittest
from pathlib import Path

from oxcrypto.kem.ml_kem import ML_KEM, MLKEMPrivateKey, MLKEMPublicKey

from .vectors import check_implicit_rejection, check_key_contract, check_vectors, load

# Vectors: NIST ACVP-Server ML-KEM-keyGen-FIPS203 (seed d || z -> ek) and
# ML-KEM-encapDecap-FIPS203 encapsulationKeyCheck. ACVP encapsulation, decapsulation
# (expanded keys) and decapsulation key checks, plus libcrux-ml-kem differential
# tests, run in Rust: tests/ml_kem.rs.


OPENSSL = json.loads(
    (
        Path(__file__).parents[1] / "data" / "encoding" / "openssl_pq_pkcs8.json"
    ).read_text(encoding="utf-8")
)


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
                    self, algorithm, MLKEMPrivateKey, MLKEMPublicKey, sizes
                )
                check_implicit_rejection(self, algorithm)

    def test_der_and_pem_keys(self):
        vector = next(v for v in OPENSSL if v["algorithm"].startswith("ML_KEM"))
        algorithm = getattr(ML_KEM, vector["algorithm"])
        seed_only = vector["seed_only"].encode()
        key = algorithm.load_private_pem(seed_only)
        self.assertEqual(algorithm.load_private_pem(vector["seed_priv"].encode()), key)
        self.assertEqual(key.to_pem(), seed_only)
        self.assertEqual(key.public_key().to_pem(), vector["public"].encode())
        der = key.to_der(password=b"password")
        self.assertEqual(algorithm.load_private_der(der, password=b"password"), key)
        public = key.public_key()
        self.assertEqual(algorithm.load_public_der(public.to_der()), public)
        self.assertEqual(algorithm.load_public_pem(public.to_pem()), public)
        both = bytearray(base64.b64decode(vector["seed_priv"].split("-----")[2]))
        both[-1] ^= 1
        for bad in (
            lambda: algorithm.load_private_der(bytes(both)),
            lambda: algorithm.load_private_pem(vector["priv_only"].encode()),
            lambda: algorithm.load_private_der(der, password=b"wrong"),
            lambda: algorithm.load_private_der(key.to_der() + b"0"),
            lambda: ML_KEM.ML_KEM_768.load_private_der(key.to_der()),
            lambda: ML_KEM.ML_KEM_768.load_public_der(public.to_der()),
            lambda: key.to_der(format="spki"),
            lambda: public.to_der(format="pkcs8"),
        ):
            with self.assertRaises(ValueError):
                bad()

    def test_parameter_sets_are_distinct(self):
        seed = bytes(range(64))
        key = ML_KEM.ML_KEM_512.load_private_bytes(seed)
        self.assertNotEqual(key, ML_KEM.ML_KEM_768.load_private_bytes(seed))
        ciphertext, _ = key.public_key().encapsulate()
        with self.assertRaises(ValueError):
            ML_KEM.ML_KEM_768.load_private_bytes(seed).decapsulate(ciphertext)
        self.assertEqual(repr(ML_KEM.ML_KEM_768), "ML_KEM.ML_KEM_768")
