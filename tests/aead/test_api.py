# API contract tests shared by every AEAD selector; no external vectors.
import copy
import pickle
import unittest

from oxcrypto import InvalidTag
from oxcrypto.aead.aegis import AEGIS
from oxcrypto.aead.aes_gcm import AES_GCM
from oxcrypto.aead.aes_gcm_siv import AES_GCM_SIV
from oxcrypto.aead.aes_siv import AES_SIV
from oxcrypto.aead.belt_dwp import BELT_DWP
from oxcrypto.aead.ccm import AES_CCM
from oxcrypto.aead.chacha20poly1305 import CHACHA20_POLY1305
from oxcrypto.aead.deoxys import DEOXYS
from oxcrypto.aead.eax import EAX
from oxcrypto.aead.ocb3 import AES_OCB3
from oxcrypto.aead.xaes_256_gcm import XAES_256_GCM
from oxcrypto.aead.xoodyak import XOODYAK

# (selector, nonce length, tag length)
CASES = [
    *((a, 12, 16) for a in (AES_GCM.AES128, AES_GCM.AES192, AES_GCM.AES256)),
    *((a, 12, 16) for a in (AES_GCM_SIV.AES128, AES_GCM_SIV.AES256)),
    *(
        (a, 16, 16)
        for a in (
            AES_SIV.AES128_CMAC,
            AES_SIV.AES256_CMAC,
            AES_SIV.AES128_PMAC,
            AES_SIV.AES256_PMAC,
        )
    ),
    *((a, 13, 16) for a in (AES_CCM.AES128, AES_CCM.AES192, AES_CCM.AES256)),
    *((a, 12, 16) for a in (AES_OCB3.AES128, AES_OCB3.AES192, AES_OCB3.AES256)),
    *((a, 16, 16) for a in (EAX.AES128, EAX.AES192, EAX.AES256)),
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
    *((a, 16, 16) for a in (AEGIS.AEGIS128L, AEGIS.AEGIS128X2, AEGIS.AEGIS128X4)),
    *((a, 32, 16) for a in (AEGIS.AEGIS256, AEGIS.AEGIS256X2, AEGIS.AEGIS256X4)),
    (XOODYAK.XOODYAK, 16, 16),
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
                        nonce, ct, bytes(tag_length), associated_data=b"ad"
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
                with self.assertRaises(ValueError):
                    key.decrypt_detached(
                        bytes(nonce_length), b"x", bytes(tag_length + 1)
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

    def test_tag_length_is_part_of_key_identity(self):
        raw = bytes(16)
        self.assertNotEqual(
            AES_CCM.AES128.from_bytes(raw, tag_length=8),
            AES_CCM.AES128.from_bytes(raw, tag_length=16),
        )
        self.assertNotEqual(AES_GCM.AES128.from_bytes(raw), EAX.AES128.from_bytes(raw))

    def test_selectors(self):
        self.assertEqual(AES_GCM.AES128, AES_GCM.AES128)
        self.assertNotEqual(AES_GCM.AES128, AES_GCM.AES256)
        self.assertIn("AES128", repr(AES_GCM.AES128))
        with self.assertRaises(TypeError):
            AES_GCM()
