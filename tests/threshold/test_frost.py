"""FROST tests.

Known-answer vectors come from RFC 9591 Appendix E (Ed25519, Ed448,
ristretto255), as shipped in the ZF FROST crates' `tests/helpers/vectors.json`.
"""

import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto.threshold.frost import FROST

VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[1] / "data" / "threshold" / "frost.json"
    ).read_text(encoding="utf-8")
)
SUITES = [getattr(FROST, name) for name in VECTORS]


def dealer(suite, min_signers=2, max_signers=3):
    shares, public = suite.generate_with_dealer(
        min_signers=min_signers, max_signers=max_signers
    )
    keys = {i: suite.load_secret_share(share) for i, share in shares.items()}
    return keys, public


def sign(suite, keys, public, message):
    rounds = {i: key.commit() for i, key in keys.items()}
    package = suite.signing_package(
        {i: commitments for i, (_, commitments) in rounds.items()}, message
    )
    shares = {i: nonces.sign(package) for i, (nonces, _) in rounds.items()}
    return public.aggregate(package, shares)


def dkg(suite, min_signers=2, max_signers=3):
    ids = range(1, max_signers + 1)
    round1 = {
        i: suite.dkg_part1(i, min_signers=min_signers, max_signers=max_signers)
        for i in ids
    }
    round2 = {}
    for i, (state, _) in round1.items():
        packages = {j: package for j, (_, package) in round1.items() if j != i}
        round2[i] = state.part2(packages)
    results = {}
    for i, (state, _) in round2.items():
        r1 = {j: package for j, (_, package) in round1.items() if j != i}
        r2 = {j: sent[i] for j, (_, sent) in round2.items() if j != i}
        results[i] = state.part3(r1, r2)
    return results


class FrostTests(unittest.TestCase):
    def test_vectors(self):
        for name, vector in VECTORS.items():
            with self.subTest(suite=name):
                suite = getattr(FROST, name)
                key = bytes.fromhex(vector["verifying_key"])
                message = bytes.fromhex(vector["message"])
                signature = bytes.fromhex(vector["signature"])
                self.assertTrue(suite.verify(signature, message, verifying_key=key))
                self.assertFalse(
                    suite.verify(signature, message + b"!", verifying_key=key)
                )
                tampered = bytearray(signature)
                tampered[-1] ^= 1
                self.assertFalse(
                    suite.verify(bytes(tampered), message, verifying_key=key)
                )
                self.assertFalse(
                    suite.verify(signature[:-1], message, verifying_key=key)
                )
                with self.assertRaises(ValueError):
                    suite.verify(signature, message, verifying_key=b"\x00" * len(key))

    def test_trusted_dealer(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                keys, public = dealer(suite)
                self.assertEqual(sorted(keys), [1, 2, 3])
                for i, key in keys.items():
                    self.assertEqual(key.identifier, i)
                    self.assertEqual(key.min_signers, 2)
                    self.assertEqual(key.verifying_key, public.verifying_key)
                    self.assertIs(key.algorithm, suite)
                signers = {i: keys[i] for i in (1, 3)}
                signature = sign(suite, signers, public, b"message")
                self.assertTrue(
                    suite.verify(
                        signature, b"message", verifying_key=public.verifying_key
                    )
                )
                self.assertFalse(
                    suite.verify(
                        signature, b"other", verifying_key=public.verifying_key
                    )
                )

    def test_dkg(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                results = dkg(suite)
                public = results[1][1]
                keys = {i: key for i, (key, _) in results.items()}
                for key, other in results.values():
                    self.assertEqual(other.verifying_key, public.verifying_key)
                    self.assertEqual(key.verifying_key, public.verifying_key)
                signature = sign(suite, {i: keys[i] for i in (2, 3)}, public, b"msg")
                self.assertTrue(
                    suite.verify(signature, b"msg", verifying_key=public.verifying_key)
                )

    def test_serialization_round_trip(self):
        for suite in SUITES:
            with self.subTest(suite=suite):
                keys, public = dealer(suite)
                loaded = {
                    i: suite.load_key_package(k.to_bytes()) for i, k in keys.items()
                }
                for i, key in loaded.items():
                    self.assertEqual(key.to_bytes(), keys[i].to_bytes())
                public = suite.load_public_key_package(public.to_bytes())
                signature = sign(suite, {1: loaded[1], 2: loaded[2]}, public, b"m")
                self.assertTrue(
                    suite.verify(signature, b"m", verifying_key=public.verifying_key)
                )

    def test_states_are_single_use(self):
        suite = FROST.ED25519
        keys, _ = dealer(suite)
        rounds = {i: keys[i].commit() for i in (1, 2)}
        package = suite.signing_package({i: c for i, (_, c) in rounds.items()}, b"m")
        nonces = rounds[1][0]
        nonces.sign(package)
        with self.assertRaisesRegex(ValueError, "already been used"):
            nonces.sign(package)

        round1 = {i: suite.dkg_part1(i, min_signers=2, max_signers=2) for i in (1, 2)}
        state, _ = round1[1]
        state2, _ = state.part2({2: round1[2][1]})
        with self.assertRaisesRegex(ValueError, "already been used"):
            state.part2({2: round1[2][1]})
        _, sent_b = round1[2][0].part2({1: round1[1][1]})
        state2.part3({2: round1[2][1]}, {2: sent_b[1]})
        with self.assertRaisesRegex(ValueError, "already been used"):
            state2.part3({2: round1[2][1]}, {2: sent_b[1]})

    def test_failed_part3_keeps_state(self):
        suite = FROST.ED25519
        round1 = {i: suite.dkg_part1(i, min_signers=2, max_signers=2) for i in (1, 2)}
        state, _ = round1[1][0].part2({2: round1[2][1]})
        _, sent = round1[2][0].part2({1: round1[1][1]})
        with self.assertRaises(ValueError):
            state.part3({2: round1[2][1]}, {})
        key, _ = state.part3({2: round1[2][1]}, {2: sent[1]})
        self.assertEqual(key.identifier, 1)

    def test_invalid_parameters(self):
        suite = FROST.RISTRETTO255
        for min_signers, max_signers in ((1, 3), (4, 3), (0, 0)):
            with self.assertRaises(ValueError):
                suite.generate_with_dealer(
                    min_signers=min_signers, max_signers=max_signers
                )
            with self.assertRaises(ValueError):
                suite.dkg_part1(1, min_signers=min_signers, max_signers=max_signers)
        with self.assertRaises(ValueError):
            suite.dkg_part1(0, min_signers=2, max_signers=3)
        with self.assertRaises(ValueError):
            suite.dkg_part1(65536, min_signers=2, max_signers=3)
        for load in (
            suite.load_secret_share,
            suite.load_key_package,
            suite.load_public_key_package,
        ):
            with self.assertRaises(ValueError):
                load(b"\x00" * 8)

        keys, public = dealer(suite)
        nonces, commitments = keys[1].commit()
        package = suite.signing_package({1: commitments}, b"m")
        with self.assertRaises(ValueError):
            nonces.sign(package)
        with self.assertRaises(ValueError):
            public.aggregate(package, {})

    def test_mismatched_suite(self):
        keys, public = dealer(FROST.ED25519)
        with self.assertRaises(ValueError):
            FROST.ED448.load_key_package(keys[1].to_bytes())
        with self.assertRaises(ValueError):
            FROST.RISTRETTO255.load_public_key_package(public.to_bytes())

    def test_wrong_types(self):
        suite = FROST.ED25519
        with self.assertRaises(TypeError):
            suite.load_key_package("key")
        with self.assertRaises(TypeError):
            suite.signing_package({1: "commitment"}, b"m")
        with self.assertRaises(TypeError):
            suite.signing_package({"1": b"commitment"}, b"m")
        with self.assertRaises(TypeError):
            suite.verify(b"s", "m", verifying_key=b"k")
        with self.assertRaises(TypeError):
            suite.generate_with_dealer(2, 3)

    def test_no_copy_or_pickle(self):
        suite = FROST.ED448
        keys, public = dealer(suite)
        nonces, _ = keys[1].commit()
        round1, _ = suite.dkg_part1(1, min_signers=2, max_signers=3)
        for secret in (keys[1], nonces, round1):
            with self.subTest(secret=type(secret).__name__):
                self.assertNotIn(keys[1].to_bytes().hex(), repr(secret))
                with self.assertRaises(TypeError):
                    pickle.dumps(secret)
                with self.assertRaises(TypeError):
                    copy.copy(secret)
        self.assertEqual(
            repr(keys[2]), "FrostKeyPackage(algorithm=FROST.ED448, identifier=2)"
        )
        self.assertEqual(repr(public), "FrostPublicKeyPackage(algorithm=FROST.ED448)")


if __name__ == "__main__":
    unittest.main()
