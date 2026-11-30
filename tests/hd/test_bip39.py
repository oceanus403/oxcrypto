import copy
import json
import pickle
import unicodedata
import unittest
from pathlib import Path

from oxcrypto.hd.bip32 import BIP32
from oxcrypto.hd.bip39 import BIP39, Mnemonic

# Vectors: trezor/python-mnemonic vectors.json (BIP-39 reference implementation,
# passphrase "TREZOR") and bip32JP test_JP_BIP39.json (Japanese passphrases).

DATA = Path(__file__).resolve().parents[1] / "data" / "hd"


class Bip39Tests(unittest.TestCase):
    def test_reference_vectors(self):
        vectors = json.loads((DATA / "bip39.json").read_text(encoding="utf-8"))
        self.assertEqual(len(vectors), 10)
        for language, cases in vectors.items():
            bip39 = getattr(BIP39, language.upper())
            for vector in cases:
                with self.subTest(language=language, entropy=vector["entropy"]):
                    entropy = bytes.fromhex(vector["entropy"])
                    mnemonic = bip39.load_entropy(entropy)
                    self.assertEqual(mnemonic.to_phrase(), vector["mnemonic"])
                    parsed = bip39.load_phrase(vector["mnemonic"])
                    self.assertEqual(parsed, mnemonic)
                    self.assertEqual(parsed.to_entropy(), entropy)
                    self.assertEqual(parsed.words, len(entropy) * 3 // 4)
                    seed = parsed.to_seed(passphrase="TREZOR")
                    self.assertEqual(seed.hex(), vector["seed"])
                    master = BIP32.SECP256K1.load_mnemonic(parsed, passphrase="TREZOR")
                    self.assertEqual(master.to_xprv(), vector["xprv"])

    def test_japanese_vectors(self):
        vectors = json.loads((DATA / "bip39_japanese.json").read_text(encoding="utf-8"))
        for vector in vectors:
            with self.subTest(entropy=vector["entropy"]):
                mnemonic = BIP39.JAPANESE.load_entropy(bytes.fromhex(vector["entropy"]))
                # These vectors store phrases in NFKD; the wordlist is NFC.
                nfkd = unicodedata.normalize("NFKD", vector["mnemonic"])
                phrase = unicodedata.normalize("NFKD", mnemonic.to_phrase())
                self.assertEqual(phrase, nfkd)
                self.assertIn("\u3000", mnemonic.to_phrase())
                parsed = BIP39.JAPANESE.load_phrase(vector["mnemonic"])
                seed = parsed.to_seed(passphrase=vector["passphrase"])
                self.assertEqual(seed.hex(), vector["seed"])
                master = BIP32.SECP256K1.load_seed(seed)
                secret = parsed.to_seed_secret(passphrase=vector["passphrase"])
                self.assertEqual(BIP32.SECP256K1.load_seed(secret), master)
                self.assertEqual(master.to_xprv(), vector["bip32_xprv"])

    def test_generate(self):
        for words in (12, 15, 18, 21, 24):
            mnemonic = BIP39.ENGLISH.generate(words=words)
            self.assertEqual(mnemonic.words, words)
            self.assertEqual(len(mnemonic.to_entropy()), words * 4 // 3)
            self.assertEqual(BIP39.ENGLISH.load_phrase(mnemonic.to_phrase()), mnemonic)
        self.assertEqual(BIP39.KOREAN.generate().words, 24)
        self.assertNotEqual(BIP39.ENGLISH.generate(), BIP39.ENGLISH.generate())

    def test_contract(self):
        mnemonic = BIP39.ENGLISH.load_entropy(bytes(16))
        self.assertIsInstance(mnemonic, Mnemonic)
        self.assertIs(mnemonic.language, BIP39.ENGLISH)
        self.assertEqual(repr(mnemonic), "Mnemonic(language=BIP39.ENGLISH, words=12)")
        self.assertNotIn("abandon", repr(mnemonic))
        self.assertNotEqual(mnemonic, BIP39.FRENCH.load_entropy(bytes(16)))
        self.assertNotEqual(mnemonic, bytes(16))
        with self.assertRaises(TypeError):
            copy.copy(mnemonic)
        with self.assertRaises(TypeError):
            pickle.dumps(mnemonic)
        with self.assertRaises(TypeError):
            BIP39.ENGLISH.load_entropy("00" * 16)
        with self.assertRaises(TypeError):
            BIP39.ENGLISH.load_phrase(b"abandon")
        with self.assertRaises(TypeError):
            BIP32.SECP256K1.load_mnemonic(bytes(16))

    def test_invalid(self):
        phrase = " ".join(["abandon"] * 11 + ["about"])
        for entropy in (bytes(15), bytes(17), bytes(33), b""):
            with self.subTest(entropy=len(entropy)), self.assertRaises(ValueError):
                BIP39.ENGLISH.load_entropy(entropy)
        for words in (0, 11, 13, 27):
            with self.subTest(words=words), self.assertRaises(ValueError):
                BIP39.ENGLISH.generate(words=words)
        bad = [
            " ".join(["abandon"] * 12),  # checksum
            " ".join(["abandon"] * 11),  # word count
            phrase.replace("about", "aboutx"),  # unknown word
            phrase.replace("about", "abo"),  # prefix only
        ]
        for value in bad:
            with self.subTest(phrase=value), self.assertRaises(ValueError):
                BIP39.ENGLISH.load_phrase(value)
        with self.assertRaises(ValueError):
            BIP39.FRENCH.load_phrase(phrase)


if __name__ == "__main__":
    unittest.main()
