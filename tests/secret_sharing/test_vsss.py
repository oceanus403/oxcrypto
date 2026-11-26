"""Shamir, Feldman and Pedersen secret sharing tests.

There are no published known-answer vectors: shares are randomized. The
tests check recovery from every threshold subset, verification against the
published verifiers, and rejection of tampered shares, as vsss-rs 6.0.1's own
tests do. The secp256k1 group order below is from SEC 2.
"""

import itertools
import unittest

from oxcrypto.secret_sharing.feldman import FELDMAN
from oxcrypto.secret_sharing.pedersen import PEDERSEN
from oxcrypto.secret_sharing.shamir import SHAMIR

SECRET = bytes(31) + b"\x2a"
SECP256K1_ORDER = bytes.fromhex(
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
)


def tamper(data, index=-1):
    data = bytearray(data)
    data[index] ^= 1
    return bytes(data)


class ShamirTests(unittest.TestCase):
    def test_round_trip(self):
        secret = b"correct horse battery staple"
        shares = SHAMIR.GF256.split(secret, threshold=3, shares=5)
        self.assertEqual(len(shares), 5)
        self.assertEqual({len(s) for s in shares}, {len(secret) + 1})
        for subset in itertools.combinations(shares, 3):
            self.assertEqual(SHAMIR.GF256.combine(list(subset)), secret)
        self.assertNotEqual(SHAMIR.GF256.combine(shares[:2]), secret)
        self.assertNotEqual(SHAMIR.GF256.split(secret, threshold=3, shares=5), shares)

    def test_invalid(self):
        for kwargs in (
            {"threshold": 1, "shares": 3},
            {"threshold": 4, "shares": 3},
            {"threshold": 2, "shares": 256},
        ):
            with self.subTest(**kwargs), self.assertRaises(ValueError):
                SHAMIR.GF256.split(b"secret", **kwargs)
        with self.assertRaises(ValueError):
            SHAMIR.GF256.split(b"", threshold=2, shares=3)
        shares = SHAMIR.GF256.split(b"secret", threshold=2, shares=3)
        with self.assertRaises(ValueError):
            SHAMIR.GF256.combine([shares[0], shares[0]])
        with self.assertRaises(ValueError):
            SHAMIR.GF256.combine([shares[0], shares[1][:-1]])

    def test_types(self):
        with self.assertRaises(TypeError):
            SHAMIR.GF256.split("secret", threshold=2, shares=3)
        with self.assertRaises(TypeError):
            SHAMIR.GF256.split(b"secret", 2, 3)
        self.assertEqual(repr(SHAMIR.GF256), "SHAMIR.GF256")


class FeldmanPedersenTests(unittest.TestCase):
    def test_feldman(self):
        for alg in (FELDMAN.P256, FELDMAN.SECP256K1):
            with self.subTest(alg=repr(alg)):
                shares, verifiers = alg.split(SECRET, threshold=2, shares=3)
                self.assertEqual(len(shares), 3)
                self.assertEqual(len(verifiers), 3)
                for share in shares:
                    self.assertIs(alg.verify(share, verifiers), True)
                    self.assertIs(alg.verify(tamper(share), verifiers), False)
                for subset in itertools.combinations(shares, 2):
                    self.assertEqual(alg.combine(list(subset)), SECRET)
                self.assertIs(alg.verify(b"", verifiers), False)
                other = alg.split(SECRET, threshold=2, shares=3)[1]
                self.assertFalse(alg.verify(shares[0], other))
                with self.assertRaises(ValueError):
                    alg.verify(b"", verifiers[:1])

    def test_pedersen(self):
        for alg in (PEDERSEN.P256, PEDERSEN.SECP256K1):
            with self.subTest(alg=repr(alg)):
                shares, blinders, verifiers = alg.split(SECRET, threshold=2, shares=3)
                self.assertEqual(len(blinders), 3)
                self.assertEqual(len(verifiers), 4)
                for share, blinder in zip(shares, blinders):
                    self.assertIs(alg.verify(share, blinder, verifiers), True)
                    self.assertFalse(alg.verify(tamper(share), blinder, verifiers))
                    self.assertFalse(alg.verify(share, tamper(blinder), verifiers))
                self.assertIs(alg.verify(b"", blinders[0], verifiers), False)
                self.assertIs(alg.verify(shares[0], b"", verifiers), False)
                self.assertFalse(alg.verify(shares[0], blinders[1], verifiers))
                for subset in itertools.combinations(shares, 2):
                    self.assertEqual(alg.combine(list(subset)), SECRET)

    def test_invalid(self):
        for alg in (FELDMAN.P256, PEDERSEN.SECP256K1):
            with self.subTest(alg=repr(alg)):
                for secret in (bytes(32), SECRET[1:], SECP256K1_ORDER + b""):
                    if alg is FELDMAN.P256 and secret == SECP256K1_ORDER:
                        continue
                    with self.assertRaises(ValueError):
                        alg.split(secret, threshold=2, shares=3)
                with self.assertRaises(ValueError):
                    alg.split(SECRET, threshold=4, shares=3)
                shares = alg.split(SECRET, threshold=2, shares=3)[0]
                with self.assertRaises(ValueError):
                    alg.combine([shares[0], shares[0]])
                with self.assertRaises(ValueError):
                    alg.combine([shares[0], shares[1][:-1]])
        with self.assertRaises(ValueError):
            FELDMAN.P256.verify(bytes(64), [b"\x02" + bytes(31)] * 2)
        shares, verifiers = FELDMAN.P256.split(SECRET, threshold=2, shares=3)
        identity = bytes(33)
        with self.assertRaises(ValueError):
            FELDMAN.P256.verify(shares[0], [identity] * 3)
        with self.assertRaises(ValueError):
            FELDMAN.P256.verify(shares[0], [verifiers[1], *verifiers[1:]])
        with self.assertRaises(ValueError):
            PEDERSEN.P256.verify(shares[0], shares[1], [verifiers[1]] * 4)
        with self.assertRaises(TypeError):
            FELDMAN.P256.split("secret", threshold=2, shares=3)
        with self.assertRaises(TypeError):
            PEDERSEN.P256.split(SECRET, 2, 3)
        self.assertEqual(repr(PEDERSEN.SECP256K1), "PEDERSEN.SECP256K1")
