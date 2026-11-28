# API contract tests shared by every AEAD selector; no external vectors.
import copy
import pickle
import unittest

from oxcrypto import InvalidTag
from oxcrypto.aead.aes_gcm import AES_GCM
from oxcrypto.aead.aes_gcm_siv import AES_GCM_SIV
from oxcrypto.aead.ascon_aead128 import ASCON_AEAD128
from oxcrypto.aead.belt_dwp import BELT_DWP
from oxcrypto.aead.chacha20poly1305 import CHACHA20_POLY1305
from oxcrypto.aead.deoxys import DEOXYS
from oxcrypto.aead.xaes_256_gcm import XAES_256_GCM
from oxcrypto.aead.xoodyak import XOODYAK

# (selector, nonce length, tag length)
CASES = [
    *((a, 12, 16) for a in (AES_GCM.AES128, AES_GCM.AES192, AES_GCM.AES256)),
    *((a, 12, 16) for a in (AES_GCM_SIV.AES128, AES_GCM_SIV.AES256)),
    *(
        (a, 12, 16)
        for a in (
            CHACHA20_POLY1305.CHACHA20,
            CHACHA20_POLY1305.CHACHA12,
            CHACHA20_POLY1305.CHACHA8,
        )
    ),
    *(
        (a, 24, 16)
        for a in (
            CHACHA20_POLY1305.XCHACHA20,
            CHACHA20_POLY1305.XCHACHA12,
            CHACHA20_POLY1305.XCHACHA8,
        )
    ),
    (DEOXYS.DEOXYS_I_128, 8, 16),
    (DEOXYS.DEOXYS_I_256, 8, 16),
    (DEOXYS.DEOXYS_II_128, 15, 16),
    (DEOXYS.DEOXYS_II_256, 15, 16),
    (BELT_DWP.BELT_DWP, 16, 8),
    (XAES_256_GCM.XAES_256_GCM, 24, 16),
    (XOODYAK.XOODYAK, 16, 16),
    (ASCON_AEAD128.ASCON_AEAD128, 16, 16),
]


class AeadApiTests(unittest.TestCase):
    def test_round_trip_and_tampering(self):
        for algorithm, nonce_length, tag_length in CASES:
            with self.subTest(algorithm=algorithm):
                key = algorithm.generate()
                raw = key.to_bytes()
                nonce = bytes(range(nonce_length))
                sealed = algorithm.encrypt(
                    raw, nonce, b"message", associated_data=b"ad"
                )
                self.assertEqual(len(sealed), 7 + tag_length)
                self.assertEqual(
                    key.decrypt(nonce, sealed, associated_data=b"ad"), b"message"
                )
                ct, tag = key.encrypt_detached(nonce, b"message", associated_data=b"ad")
                self.assertEqual((len(ct), len(tag)), (7, tag_length))
                self.assertEqual(
                    algorithm.decrypt_detached(
                        raw, nonce, ct, tag, associated_data=b"ad"
                    ),
                    b"message",
                )
                flipped = bytes([sealed[0] ^ 1]) + sealed[1:]
                for data, ad in ((flipped, b"ad"), (sealed, b"AD"), (sealed, b"")):
                    with self.assertRaises(InvalidTag):
                        key.decrypt(nonce, data, associated_data=ad)
                with self.assertRaises(InvalidTag):
                    key.decrypt(nonce, sealed[: tag_length - 1])
                with self.assertRaises(InvalidTag):
                    key.decrypt_detached(
                        nonce,
                        ct,
                        tag[:-1] + bytes([tag[-1] ^ 1]),
                        associated_data=b"ad",
                    )

    def test_invalid_lengths(self):
        for algorithm, nonce_length, tag_length in CASES:
            with self.subTest(algorithm=algorithm):
                key = algorithm.generate()
                raw = key.to_bytes()
                for bad in (raw[:-1], raw + b"\0", b""):
                    with self.assertRaises(ValueError):
                        algorithm.from_bytes(bad)
                    with self.assertRaises(ValueError):
                        algorithm.encrypt(bad, bytes(nonce_length), b"x")
                for bad in (0, nonce_length + 1):
                    with self.assertRaises(ValueError):
                        key.encrypt(bytes(bad), b"x")
                    with self.assertRaises(ValueError):
                        key.decrypt(bytes(bad), bytes(tag_length + 1))
                with self.assertRaises(InvalidTag):
                    key.decrypt_detached(
                        bytes(nonce_length), b"x", bytes(tag_length + 1)
                    )
                with self.assertRaises(InvalidTag):
                    algorithm.decrypt_detached(
                        raw, bytes(nonce_length), b"x", bytes(tag_length + 1)
                    )

    def test_types(self):
        for algorithm, nonce_length, _ in CASES:
            with self.subTest(algorithm=algorithm):
                key = algorithm.generate()
                nonce = bytes(nonce_length)
                for args in (("x", nonce), (b"x", "n" * nonce_length)):
                    with self.assertRaises(TypeError):
                        key.encrypt(args[1], args[0])
                with self.assertRaises(TypeError):
                    key.encrypt(nonce, b"x", b"ad")
                with self.assertRaises(TypeError):
                    key.encrypt(nonce, b"x", associated_data="ad")
                with self.assertRaises(TypeError):
                    algorithm.from_bytes("00" * 16)
                with self.assertRaises(TypeError):
                    algorithm.encrypt(key=key.to_bytes(), nonce=nonce, data=b"x")

    def test_key_objects(self):
        for algorithm, _, _ in CASES:
            with self.subTest(algorithm=algorithm):
                key = algorithm.generate()
                raw = key.to_bytes()
                same = algorithm.from_bytes(raw)
                self.assertIs(key.algorithm, algorithm)
                self.assertEqual(key, same)
                self.assertNotEqual(key, algorithm.generate())
                self.assertNotEqual(key, raw)
                self.assertNotEqual(algorithm.generate().to_bytes(), raw)
                self.assertNotIn(raw.hex(), repr(key))
                self.assertNotIn(raw.hex(), repr(key).lower())
                for op in (pickle.dumps, copy.copy, copy.deepcopy):
                    with self.assertRaises(TypeError):
                        op(key)

    def test_algorithm_is_part_of_key_identity(self):
        raw = bytes(32)
        self.assertNotEqual(
            AES_GCM.AES256.from_bytes(raw), CHACHA20_POLY1305.CHACHA20.from_bytes(raw)
        )

    def test_selectors(self):
        self.assertEqual(AES_GCM.AES128, AES_GCM.AES128)
        self.assertNotEqual(AES_GCM.AES128, AES_GCM.AES256)
        self.assertIn("AES128", repr(AES_GCM.AES128))
        with self.assertRaises(TypeError):
            AES_GCM()
