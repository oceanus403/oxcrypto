"""BLS signature tests.

Known-answer vectors are the Ethereum consensus BLS test suite
(ethereum/bls12-381-tests v0.1.2), which uses the min-pk proof-of-possession
ciphersuite. No published vectors exist for the min-sig PoP ciphersuite, so
min-sig is covered by round trips, cross-checks and failure cases.
"""

import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto.signature.bls import BLS

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[1] / "data" / "signature" / "bls.json"
    ).read_text()
)
VARIANTS = (BLS.MIN_PK, BLS.MIN_SIG)


def unhex(value):
    return bytes.fromhex(value.removeprefix("0x"))


def public_keys(values):
    return [BLS.MIN_PK.load_public_bytes(unhex(value)) for value in values]


class VectorTests(unittest.TestCase):
    def test_sign(self):
        for case in VECTORS["sign"]:
            with self.subTest(case["name"]):
                privkey = unhex(case["input"]["privkey"])
                if case["output"] is None:
                    with self.assertRaises(ValueError):
                        BLS.MIN_PK.load_private_bytes(privkey)
                    continue
                key = BLS.MIN_PK.load_private_bytes(privkey)
                message = unhex(case["input"]["message"])
                self.assertEqual(key.sign(message), unhex(case["output"]))

    def test_verify(self):
        for case in VECTORS["verify"]:
            with self.subTest(case["name"]):
                data = case["input"]
                try:
                    key = BLS.MIN_PK.load_public_bytes(unhex(data["pubkey"]))
                except ValueError:
                    self.assertFalse(case["output"])
                    continue
                result = key.verify(unhex(data["signature"]), unhex(data["message"]))
                self.assertIs(result, case["output"])

    def test_aggregate(self):
        for case in VECTORS["aggregate"]:
            with self.subTest(case["name"]):
                signatures = [unhex(value) for value in case["input"]]
                if case["output"] is None:
                    with self.assertRaises(ValueError):
                        BLS.MIN_PK.aggregate(signatures)
                    continue
                self.assertEqual(
                    BLS.MIN_PK.aggregate(signatures), unhex(case["output"])
                )

    def test_fast_aggregate_verify(self):
        for case in VECTORS["fast_aggregate_verify"]:
            with self.subTest(case["name"]):
                data = case["input"]
                try:
                    keys = public_keys(data["pubkeys"])
                except ValueError:
                    self.assertFalse(case["output"])
                    continue
                result = BLS.MIN_PK.fast_aggregate_verify(
                    unhex(data["signature"]), unhex(data["message"]), keys
                )
                self.assertIs(result, case["output"])

    def test_aggregate_verify(self):
        for case in VECTORS["aggregate_verify"]:
            with self.subTest(case["name"]):
                data = case["input"]
                try:
                    keys = public_keys(data["pubkeys"])
                except ValueError:
                    self.assertFalse(case["output"])
                    continue
                messages = [unhex(value) for value in data["messages"]]
                result = BLS.MIN_PK.aggregate_verify(
                    unhex(data["signature"]), messages, keys
                )
                self.assertIs(result, case["output"])


class RoundTripTests(unittest.TestCase):
    def test_sign_verify_aggregate(self):
        for variant, pk_size, sig_size in ((BLS.MIN_PK, 48, 96), (BLS.MIN_SIG, 96, 48)):
            with self.subTest(variant=repr(variant)):
                keys = [variant.generate() for _ in range(3)]
                publics = [key.public_key() for key in keys]
                self.assertEqual({len(p.to_bytes()) for p in publics}, {pk_size})
                message = b"message"
                signatures = [key.sign(message) for key in keys]
                self.assertEqual({len(s) for s in signatures}, {sig_size})
                self.assertIs(publics[0].verify(signatures[0], message), True)
                self.assertFalse(publics[0].verify(signatures[0], b"other"))
                self.assertFalse(publics[1].verify(signatures[0], message))
                self.assertFalse(publics[0].verify(signatures[0][:-1], message))

                aggregate = variant.aggregate(signatures)
                self.assertTrue(
                    variant.fast_aggregate_verify(aggregate, message, publics)
                )
                self.assertFalse(
                    variant.fast_aggregate_verify(aggregate, message, publics[:2])
                )
                self.assertFalse(variant.fast_aggregate_verify(aggregate, message, []))

                messages = [b"a", b"b", b"a"]
                aggregate = variant.aggregate(
                    [key.sign(m) for key, m in zip(keys, messages)]
                )
                self.assertTrue(variant.aggregate_verify(aggregate, messages, publics))
                self.assertFalse(
                    variant.aggregate_verify(aggregate, [b"a", b"b", b"c"], publics)
                )
                with self.assertRaises(ValueError):
                    variant.aggregate_verify(aggregate, messages[:2], publics)

    def test_proof_of_possession(self):
        for variant in VARIANTS:
            with self.subTest(variant=repr(variant)):
                key, other = variant.generate(), variant.generate()
                proof = key.prove_possession()
                public = key.public_key()
                self.assertIs(public.verify_possession(proof), True)
                self.assertFalse(other.public_key().verify_possession(proof))
                # A proof is not a signature over the public key bytes.
                self.assertNotEqual(proof, key.sign(public.to_bytes()))
                self.assertFalse(public.verify(proof, public.to_bytes()))

    def test_serialization(self):
        for variant in VARIANTS:
            with self.subTest(variant=repr(variant)):
                key = variant.generate()
                loaded = variant.load_private_bytes(key.to_bytes())
                self.assertEqual(loaded, key)
                self.assertNotEqual(variant.generate(), key)
                public = variant.load_public_bytes(key.public_key().to_bytes())
                self.assertEqual(public, key.public_key())
                self.assertIs(public.algorithm, variant)

    def test_variant_mismatch(self):
        pk = BLS.MIN_PK.generate().public_key()
        with self.assertRaises(ValueError):
            BLS.MIN_SIG.fast_aggregate_verify(bytes(48), b"m", [pk])
        with self.assertRaises(ValueError):
            BLS.MIN_SIG.load_public_bytes(pk.to_bytes())
        with self.assertRaises(ValueError):
            BLS.MIN_SIG.aggregate([BLS.MIN_PK.generate().sign(b"m")])


class InvalidTests(unittest.TestCase):
    def test_invalid_keys(self):
        order = unhex(
            "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
        )
        for variant in VARIANTS:
            for data in (b"", bytes(32), order, b"\x01" * 31):
                with (
                    self.subTest(variant=repr(variant), data=data.hex()),
                    self.assertRaises(ValueError),
                ):
                    variant.load_private_bytes(data)
        with self.assertRaises(ValueError):
            BLS.MIN_PK.load_public_bytes(b"\xc0" + bytes(47))
        with self.assertRaises(ValueError):
            BLS.MIN_PK.load_public_bytes(bytes(48))
        with self.assertRaises(ValueError):
            BLS.MIN_PK.aggregate([b"\x00" * 96])

    def test_types(self):
        key = BLS.MIN_PK.generate()
        with self.assertRaises(TypeError):
            key.sign("message")
        with self.assertRaises(TypeError):
            BLS.MIN_PK.load_private_bytes(key.to_bytes().hex())
        with self.assertRaises(TypeError):
            BLS.MIN_PK.fast_aggregate_verify(b"", b"", [key.public_key().to_bytes()])

    def test_no_copy_or_pickle_and_repr(self):
        key = BLS.MIN_SIG.generate()
        for obj in (key, key.public_key()):
            with self.subTest(type(obj).__name__):
                with self.assertRaises(TypeError):
                    pickle.dumps(obj)
                with self.assertRaises(TypeError):
                    copy.copy(obj)
        self.assertEqual(repr(key), "BLSPrivateKey(algorithm=MIN_SIG)")
        self.assertEqual(repr(key.public_key()), "BLSPublicKey(algorithm=MIN_SIG)")
        self.assertEqual(repr(BLS.MIN_PK), "BLS.MIN_PK")
