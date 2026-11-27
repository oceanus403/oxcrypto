# STREAM (Hoang, Reyhanitabar, Rogaway, Vizár, "Online Authenticated-Encryption
# and its Nonce-Reuse Misuse-Resistance", CRYPTO 2015) via aead-stream 0.6.0.
# BE32 segments are checked against the one-shot AEAD with the derived nonce.
import struct
import unittest

from oxcrypto import InvalidTag
from oxcrypto.aead.aes_gcm import AES_GCM
from oxcrypto.aead.chacha20poly1305 import CHACHA20_POLY1305

from .test_api import CASES


def seal(key, nonce, chunks, counter="be32"):
    encryptor = key.encryptor(nonce, counter=counter)
    out = [encryptor.encrypt_next(c, associated_data=b"ad") for c in chunks[:-1]]
    return [*out, encryptor.encrypt_last(chunks[-1], associated_data=b"ad")]


class StreamTests(unittest.TestCase):
    def test_round_trip_all_algorithms(self):
        chunks = [b"first", b"second", b"last"]
        for algorithm, nonce_length, _ in CASES:
            for counter, overhead in (("be32", 5), ("le31", 4)):
                with self.subTest(algorithm=algorithm, counter=counter):
                    key = algorithm.generate()
                    nonce = bytes(nonce_length - overhead)
                    sealed = seal(key, nonce, chunks, counter)
                    decryptor = key.decryptor(nonce, counter=counter)
                    opened = [
                        decryptor.decrypt_next(s, associated_data=b"ad")
                        for s in sealed[:-1]
                    ]
                    opened.append(
                        decryptor.decrypt_last(sealed[-1], associated_data=b"ad")
                    )
                    self.assertEqual(opened, chunks)

    def test_be32_nonce_construction(self):
        key = AES_GCM.AES128.generate()
        prefix = bytes(range(7))
        sealed = seal(key, prefix, [b"a", b"b", b"c"])
        for i, segment in enumerate(sealed):
            nonce = prefix + struct.pack(">I", i) + bytes([i == 2])
            self.assertEqual(
                key.decrypt(nonce, segment, associated_data=b"ad"), b"abc"[i : i + 1]
            )

    def test_le31_nonce_construction(self):
        key = AES_GCM.AES128.generate()
        prefix = bytes(range(8))
        sealed = seal(key, prefix, [b"a", b"b"], "le31")
        for i, segment in enumerate(sealed):
            nonce = prefix + struct.pack("<I", i | (i == 1) << 31)
            self.assertEqual(
                key.decrypt(nonce, segment, associated_data=b"ad"), b"ab"[i : i + 1]
            )

    def test_reorder_truncation_and_tamper(self):
        key = CHACHA20_POLY1305.CHACHA20.generate()
        nonce = bytes(7)
        sealed = seal(key, nonce, [b"a", b"b", b"c"])
        tampered = sealed[0][:-1] + bytes([sealed[0][-1] ^ 1])
        attacks = [
            lambda d: d.decrypt_next(sealed[1], associated_data=b"ad"),
            lambda d: d.decrypt_last(sealed[0], associated_data=b"ad"),
            lambda d: d.decrypt_next(sealed[0], associated_data=b"AD"),
            lambda d: d.decrypt_next(tampered, associated_data=b"ad"),
        ]
        for attack in attacks:
            decryptor = key.decryptor(nonce)
            with self.assertRaises(InvalidTag):
                attack(decryptor)
            with self.assertRaises(ValueError):
                decryptor.decrypt_next(sealed[0], associated_data=b"ad")

    def test_single_use(self):
        key = AES_GCM.AES256.generate()
        encryptor = key.encryptor(bytes(7))
        encryptor.encrypt_last(b"x")
        for op in (encryptor.encrypt_next, encryptor.encrypt_last):
            with self.assertRaises(ValueError):
                op(b"y")
        decryptor = key.decryptor(bytes(7))
        decryptor.decrypt_last(seal(key, bytes(7), [b"x"])[0], associated_data=b"ad")
        with self.assertRaises(ValueError):
            decryptor.decrypt_last(b"")

    def test_invalid_parameters(self):
        key = AES_GCM.AES128.generate()
        for nonce, counter in (
            (bytes(8), "be32"),
            (bytes(7), "le31"),
            (bytes(7), "be64"),
        ):
            with self.assertRaises(ValueError):
                key.encryptor(nonce, counter=counter)
            with self.assertRaises(ValueError):
                key.decryptor(nonce, counter=counter)
        with self.assertRaises(TypeError):
            key.encryptor(bytes(7), "be32")
        with self.assertRaises(TypeError):
            key.encryptor(bytes(7)).encrypt_next("text")
