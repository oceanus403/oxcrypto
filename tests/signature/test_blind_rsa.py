"""RSA blind signature (RFC 9474) tests against RFC 9474 Appendix A."""

import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto.signature.blind_rsa import BLIND_RSA

DATA = json.loads(
    (
        Path(__file__).resolve().parents[1] / "data" / "signature" / "blind_rsa.json"
    ).read_text(encoding="utf-8")
)
VARIANTS = [
    BLIND_RSA.SHA384_PSS_RANDOMIZED,
    BLIND_RSA.SHA384_PSSZERO_RANDOMIZED,
    BLIND_RSA.SHA384_PSS_DETERMINISTIC,
    BLIND_RSA.SHA384_PSSZERO_DETERMINISTIC,
]
RANDOMIZED = VARIANTS[:2]


def vector_key(vector):
    alg = getattr(BLIND_RSA, vector["variant"])
    return alg.load_private_der(bytes.fromhex(vector["private_key_pkcs1"]))


class BlindRSATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = BLIND_RSA.SHA384_PSS_RANDOMIZED.generate()

    def test_vectors(self):
        for vector in DATA["vectors"]:
            with self.subTest(variant=vector["variant"]):
                key = vector_key(vector)
                public = key.public_key()
                blinded = bytes.fromhex(vector["blinded_msg"])
                self.assertEqual(key.blind_sign(blinded).hex(), vector["blind_sig"])
                sig = bytes.fromhex(vector["sig"])
                msg = bytes.fromhex(vector["msg"])
                prefix = vector.get("msg_prefix")
                randomizer = bytes.fromhex(prefix) if prefix else None
                self.assertTrue(public.verify(sig, msg, randomizer=randomizer))
                self.assertFalse(public.verify(sig, msg + b"x", randomizer=randomizer))
                tampered = bytes([sig[0] ^ 1]) + sig[1:]
                self.assertFalse(public.verify(tampered, msg, randomizer=randomizer))

    def test_round_trip_all_variants(self):
        for alg in VARIANTS:
            with self.subTest(alg=alg):
                key = alg.load_private_der(self.key.to_der())
                public = key.public_key()
                blinding = public.blind(b"message")
                if alg in RANDOMIZED:
                    self.assertEqual(len(blinding.randomizer), 32)
                else:
                    self.assertIsNone(blinding.randomizer)
                sig = blinding.finalize(key.blind_sign(blinding.blinded_message))
                self.assertEqual(len(sig), 256)
                r = blinding.randomizer
                self.assertTrue(public.verify(sig, b"message", randomizer=r))
                self.assertFalse(public.verify(sig, b"other", randomizer=r))

    def test_blinding_is_single_use(self):
        public = self.key.public_key()
        blinding = public.blind(b"message")
        blind_sig = self.key.blind_sign(blinding.blinded_message)
        blinding.finalize(blind_sig)
        with self.assertRaises(ValueError):
            blinding.finalize(blind_sig)

    def test_finalize_rejects_wrong_blind_signature(self):
        public = self.key.public_key()
        blinding = public.blind(b"message")
        other = public.blind(b"other")
        with self.assertRaises(ValueError):
            blinding.finalize(self.key.blind_sign(other.blinded_message))

    def test_blinding_is_unlinkable(self):
        public = self.key.public_key()
        first, second = public.blind(b"message"), public.blind(b"message")
        self.assertNotEqual(first.blinded_message, second.blinded_message)

    def test_serialization(self):
        public = self.key.public_key()
        alg = BLIND_RSA.SHA384_PSS_RANDOMIZED
        for fmt in ("pkcs8", "pkcs1"):
            self.assertEqual(
                alg.load_private_der(self.key.to_der(format=fmt)), self.key
            )
            self.assertEqual(
                alg.load_private_pem(self.key.to_pem(format=fmt)), self.key
            )
        for fmt in ("spki", "pkcs1"):
            self.assertEqual(alg.load_public_der(public.to_der(format=fmt)), public)
            self.assertEqual(alg.load_public_pem(public.to_pem(format=fmt)), public)
        self.assertTrue(self.key.to_pem().startswith(b"-----BEGIN PRIVATE KEY-----"))
        self.assertTrue(public.to_pem().startswith(b"-----BEGIN PUBLIC KEY-----"))
        other = BLIND_RSA.SHA384_PSS_DETERMINISTIC.load_private_der(self.key.to_der())
        self.assertNotEqual(other, self.key)
        self.assertNotEqual(other.public_key(), public)
        self.assertEqual(other.algorithm, BLIND_RSA.SHA384_PSS_DETERMINISTIC)

    def test_invalid_parameters(self):
        alg = BLIND_RSA.SHA384_PSS_RANDOMIZED
        public = self.key.public_key()
        with self.assertRaises(ValueError):
            alg.generate(bits=1024)
        with self.assertRaises(ValueError):
            alg.load_private_der(b"not a key")
        with self.assertRaises(ValueError):
            alg.load_public_der(b"not a key")
        with self.assertRaises(ValueError):
            alg.load_private_pem(b"\xff")
        with self.assertRaises(ValueError):
            self.key.to_der(format="spki")
        with self.assertRaises(ValueError):
            public.to_pem(format="pkcs8")
        with self.assertRaises(ValueError):
            self.key.blind_sign(b"short")
        with self.assertRaises(ValueError):
            public.verify(b"sig", b"msg")
        with self.assertRaises(ValueError):
            public.verify(b"sig", b"msg", randomizer=b"short")
        deterministic = BLIND_RSA.SHA384_PSS_DETERMINISTIC.load_public_der(
            public.to_der()
        )
        with self.assertRaises(ValueError):
            deterministic.verify(b"sig", b"msg", randomizer=bytes(32))
        self.assertFalse(public.verify(b"sig", b"msg", randomizer=bytes(32)))

    def test_types(self):
        public = self.key.public_key()
        with self.assertRaises(TypeError):
            public.blind("message")
        with self.assertRaises(TypeError):
            self.key.blind_sign("message")
        with self.assertRaises(TypeError):
            BLIND_RSA.SHA384_PSS_RANDOMIZED.generate(2048)

    def test_repr_copy_pickle(self):
        public = self.key.public_key()
        blinding = public.blind(b"message")
        for obj in (self.key, public, blinding):
            self.assertIn("BLIND_RSA.SHA384_PSS_RANDOMIZED", repr(obj))
        for obj in (self.key, blinding):
            with self.assertRaises(TypeError):
                copy.copy(obj)
            with self.assertRaises(TypeError):
                pickle.dumps(obj)


if __name__ == "__main__":
    unittest.main()
