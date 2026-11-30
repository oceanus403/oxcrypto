import copy
import json
import pickle
import unittest
from pathlib import Path

from oxcrypto.hash.sha2 import SHA2
from oxcrypto.hd.bip32 import BIP32, ExtendedPrivateKey, ExtendedPublicKey
from oxcrypto.signature.ecdsa import ECDSA
from oxcrypto.signature.schnorr import SCHNORR

# Vectors: BIP-32 test vectors 1-5 (bitcoin/bips bip-0032.mediawiki).

DATA = Path(__file__).resolve().parents[1] / "data" / "hd"
VECTORS = json.loads((DATA / "bip32.json").read_text(encoding="utf-8"))
HARDENED = 0x80000000


class Bip32Tests(unittest.TestCase):
    def test_vectors(self):
        for vector in VECTORS["valid"]:
            master = BIP32.SECP256K1.load_seed(bytes.fromhex(vector["seed"]))
            parent = None
            for chain in vector["chains"]:
                with self.subTest(seed=vector["seed"], path=chain["path"]):
                    key = master.derive_path(chain["path"])
                    self.assertEqual(key.to_xprv(), chain["xprv"])
                    self.assertEqual(key.public_key().to_xpub(), chain["xpub"])
                    self.assertEqual(BIP32.SECP256K1.load_xprv(chain["xprv"]), key)
                    public = BIP32.SECP256K1.load_xpub(chain["xpub"])
                    self.assertEqual(public, key.public_key())
                    self.assertEqual(public.to_xpub(), chain["xpub"])
                    self.assertEqual(key.depth, chain["path"].count("/"))
                    if parent is not None:
                        index = key.child_number
                        self.assertEqual(parent.derive_child(index), key)
                        self.assertEqual(key.parent_fingerprint, parent.fingerprint)
                        if index < HARDENED:
                            self.assertEqual(
                                parent.public_key().derive_child(index),
                                key.public_key(),
                            )
                    parent = key

    def test_invalid_vectors(self):
        for vector in VECTORS["invalid"]:
            with self.subTest(reason=vector["reason"]), self.assertRaises(ValueError):
                if vector["key"][1:4] == "pub":
                    BIP32.SECP256K1.load_xpub(vector["key"])
                else:
                    BIP32.SECP256K1.load_xprv(vector["key"])

    def test_paths(self):
        master = BIP32.SECP256K1.load_seed(bytes(16))
        expected = master.derive_child(44 | HARDENED).derive_child(0).derive_child(1)
        for path in ("m/44'/0/1", "m/44h/0/1", "44'/0/1"):
            with self.subTest(path=path):
                self.assertEqual(master.derive_path(path), expected)
        self.assertEqual(master.derive_path("m"), master)
        child = master.derive_child(44 | HARDENED)
        self.assertEqual(child.derive_path("0/1"), expected)
        public = child.public_key().derive_path("0/1")
        self.assertEqual(public, expected.public_key())
        self.assertEqual(expected.child_number, 1)
        self.assertEqual(child.child_number, 44 | HARDENED)
        for path in ("", "m/", "m//1", "m/x", "m/1/", "m/4294967296", "m/2147483648'"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                master.derive_path(path)
        with self.assertRaises(ValueError):
            child.derive_path("m/0")
        with self.assertRaises(ValueError):
            child.public_key().derive_child(HARDENED)
        with self.assertRaises(ValueError):
            child.public_key().derive_path("0'")

    def test_interop(self):
        key = BIP32.SECP256K1.load_seed(bytes(32)).derive_path("m/0'/1")
        ecdsa = key.to_ecdsa()
        self.assertIs(ecdsa.algorithm, ECDSA.SECP256K1)
        self.assertEqual(
            ecdsa.public_key().to_bytes(compressed=True),
            key.public_key().to_ecdsa().to_bytes(compressed=True),
        )
        signature = ecdsa.sign(b"msg", hash=SHA2.SHA256)
        self.assertTrue(
            key.public_key().to_ecdsa().verify(signature, b"msg", hash=SHA2.SHA256)
        )
        schnorr = key.to_schnorr()
        self.assertIs(schnorr.algorithm, SCHNORR.BIP340)
        # BIP-340 keys are stored with an even-y public key, so the scalar may be negated.
        compressed = ecdsa.public_key().to_bytes(compressed=True)
        self.assertEqual(schnorr.public_key().to_bytes(), compressed[1:])
        self.assertEqual(
            schnorr.public_key().to_bytes(), key.public_key().to_schnorr().to_bytes()
        )
        self.assertTrue(
            key.public_key().to_schnorr().verify(schnorr.sign(b"msg"), b"msg")
        )

    def test_contract(self):
        key = BIP32.SECP256K1.load_seed(bytes(16))
        self.assertIsInstance(key, ExtendedPrivateKey)
        self.assertIsInstance(key.public_key(), ExtendedPublicKey)
        self.assertIs(key.algorithm, BIP32.SECP256K1)
        self.assertEqual(key.parent_fingerprint, bytes(4))
        self.assertEqual(len(key.fingerprint), 4)
        self.assertEqual(
            repr(key), "ExtendedPrivateKey(algorithm=BIP32.SECP256K1, depth=0)"
        )
        self.assertNotIn(key.to_xprv(), repr(key))
        self.assertEqual(
            repr(key.public_key().derive_child(1)),
            "ExtendedPublicKey(algorithm=BIP32.SECP256K1, depth=1)",
        )
        self.assertNotEqual(key, key.derive_child(0))
        self.assertNotEqual(key, key.public_key())
        with self.assertRaises(TypeError):
            copy.copy(key)
        with self.assertRaises(TypeError):
            copy.deepcopy(key)
        with self.assertRaises(TypeError):
            pickle.dumps(key)
        for seed in (bytes(15), bytes(65)):
            with self.subTest(seed=len(seed)), self.assertRaises(ValueError):
                BIP32.SECP256K1.load_seed(seed)
        with self.assertRaises(TypeError):
            BIP32.SECP256K1.load_seed("00" * 16)
        with self.assertRaises(TypeError):
            BIP32.SECP256K1.load_xprv(key.to_xprv().encode())
        with self.assertRaises(TypeError):
            key.derive_child("1")
        with self.assertRaises(TypeError):
            key.derive_path(1)
        with self.assertRaises(ValueError):
            BIP32.SECP256K1.load_xprv(key.public_key().to_xpub())
        with self.assertRaises(ValueError):
            BIP32.SECP256K1.load_xpub(key.to_xprv())
        with self.assertRaises(ValueError):
            BIP32.SECP256K1.load_xprv("not base58")
        # SLIP-132 zprv: same payload as the test vector 1 master key.
        with self.assertRaises(ValueError):
            BIP32.SECP256K1.load_xprv(
                "zprvAWgYBBk7JR8GjzqSzmunMCS7dAbwpYTCs1YUMDXqduMA5JFHZ3iX5s2UkAR6v"
                "BdcCYYa1S5o1fVLrKsrnpCQ4WpUd6aVUWP1bS2Yy5DoaKv"
            )


if __name__ == "__main__":
    unittest.main()
