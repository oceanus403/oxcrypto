import importlib
import json
import unittest
from pathlib import Path

from oxcrypto.cipher import CipherContext, Padding, SeekableContext
from oxcrypto.cipher.aes import AES
from oxcrypto.cipher.belt_block import BELT_BLOCK
from oxcrypto.cipher.belt_ctr import BELT_CTR
from oxcrypto.cipher.cbc import CBC
from oxcrypto.cipher.cfb import CFB
from oxcrypto.cipher.cfb8 import CFB8
from oxcrypto.cipher.ctr import CTR
from oxcrypto.cipher.cts import CTS
from oxcrypto.cipher.des import DES
from oxcrypto.cipher.hazmat import ECB
from oxcrypto.cipher.ige import IGE
from oxcrypto.cipher.kuznyechik import KUZNYECHIK
from oxcrypto.cipher.magma import MAGMA
from oxcrypto.cipher.ofb import OFB
from oxcrypto.cipher.pcbc import PCBC
from oxcrypto.cipher.xts import XTS

# NIST CAVP, RFC 3962, IEEE 1619, GOST R 34.13 and STB 34.101.31 vectors as used
# by RustCrypto block-modes; the source of every vector is in the data file.
VECTORS = Path(__file__).resolve().parents[1] / "data" / "cipher" / "modes.json"
CIPHERS = {"BELT_BLOCK": BELT_BLOCK.BELT_BLOCK, "KUZNYECHIK": KUZNYECHIK.KUZNYECHIK}
CIPHERS |= {"MAGMA": MAGMA.MAGMA, "AES128": AES.AES128, "AES192": AES.AES192}
CIPHERS |= {"AES256": AES.AES256}
KEY = bytes(range(16))
IV = bytes(range(16, 32))
PADDED = (CBC.CBC, PCBC.PCBC, IGE.IGE)
STREAMS = (CFB.CFB, CFB8.CFB8, OFB.OFB)
COUNTERS = (CTR.CTR128BE, CTR.CTR128LE, CTR.CTR64BE, CTR.CTR64LE, CTR.CTR32BE)
COUNTERS += (CTR.CTR32LE,)


def chunked(context, data, size=7):
    output = b"".join(
        context.update(data[i : i + size]) for i in range(0, len(data), size)
    )
    return output + (context.finalize() if isinstance(context, CipherContext) else b"")


def iv_for(mode):
    return bytes(32) if mode is IGE.IGE else IV


class ModeVectorTests(unittest.TestCase):
    def test_vectors(self):
        for vector in json.loads(VECTORS.read_text(encoding="utf-8")):
            name = "hazmat" if vector["module"] == "ecb" else vector["module"]
            module = importlib.import_module(f"oxcrypto.cipher.{name}")
            mode = getattr(getattr(module, vector["module"].upper()), vector["variant"])
            key = bytes.fromhex(vector["key"])
            plaintext = bytes.fromhex(vector["plaintext"])
            ciphertext = bytes.fromhex(vector["ciphertext"])
            options = {}
            if vector["cipher"]:
                options["cipher"] = CIPHERS[vector["cipher"]]
            if vector["iv"]:
                options["iv"] = bytes.fromhex(vector["iv"])
            if "tweak" in vector:
                options["tweak"] = bytes.fromhex(vector["tweak"])
            if vector["module"] in ("cbc", "pcbc", "ige", "ecb"):
                options["padding"] = Padding.NONE
            with self.subTest(
                source=vector["source"], mode=mode, length=len(plaintext)
            ):
                self.assertEqual(mode.encrypt(key, plaintext, **options), ciphertext)
                self.assertEqual(mode.decrypt(key, ciphertext, **options), plaintext)
                if hasattr(mode, "encryptor"):
                    self.assertEqual(
                        chunked(mode.encryptor(key, **options), plaintext), ciphertext
                    )
                    self.assertEqual(
                        chunked(mode.decryptor(key, **options), ciphertext), plaintext
                    )


class PaddingTests(unittest.TestCase):
    def test_padding_layout(self):
        # The final block of an ECB encryption reveals the padding layout.
        expected = (
            (Padding.PKCS7, b"abc" + bytes([13] * 13)),
            (Padding.ISO7816, b"abc\x80" + bytes(12)),
            (Padding.ANSI_X923, b"abc" + bytes(12) + b"\x0d"),
        )
        for padding, block in expected:
            with self.subTest(padding=padding):
                ciphertext = ECB.ECB.encrypt(
                    KEY, b"abc", cipher=AES.AES128, padding=padding
                )
                self.assertEqual(
                    ECB.ECB.decrypt(
                        KEY, ciphertext, cipher=AES.AES128, padding=Padding.NONE
                    ),
                    block,
                )

    def test_padded_round_trip_all_lengths(self):
        paddings = (Padding.PKCS7, Padding.ISO10126, Padding.ISO7816, Padding.ANSI_X923)
        for mode in PADDED:
            for padding in paddings:
                for length in (0, 1, 15, 16, 17, 32, 33):
                    data = bytes(range(length))
                    options = {
                        "cipher": AES.AES128,
                        "iv": iv_for(mode),
                        "padding": padding,
                    }
                    with self.subTest(mode=mode, padding=padding, length=length):
                        ciphertext = mode.encrypt(KEY, data, **options)
                        self.assertEqual(len(ciphertext), (length // 16 + 1) * 16)
                        self.assertEqual(
                            chunked(mode.encryptor(KEY, **options), data), ciphertext
                        )
                        self.assertEqual(mode.decrypt(KEY, ciphertext, **options), data)
                        self.assertEqual(
                            chunked(mode.decryptor(KEY, **options), ciphertext), data
                        )

    def test_no_padding_requires_whole_blocks(self):
        for mode in PADDED:
            options = {
                "cipher": AES.AES128,
                "iv": iv_for(mode),
                "padding": Padding.NONE,
            }
            with self.subTest(mode=mode):
                self.assertEqual(len(mode.encrypt(KEY, bytes(32), **options)), 32)
                with self.assertRaises(ValueError):
                    mode.encrypt(KEY, bytes(17), **options)
                with self.assertRaises(ValueError):
                    mode.decrypt(KEY, bytes(17), **options)

    def test_invalid_padding_raises(self):
        ciphertext = CBC.CBC.encrypt(
            KEY, bytes(16), cipher=AES.AES128, iv=IV, padding=Padding.NONE
        )
        with self.assertRaisesRegex(ValueError, "invalid padding"):
            CBC.CBC.decrypt(KEY, ciphertext, cipher=AES.AES128, iv=IV)
        with self.assertRaises(ValueError):
            CBC.CBC.decrypt(KEY, ciphertext[:15], cipher=AES.AES128, iv=IV)


class StateTests(unittest.TestCase):
    def test_streams_handle_partial_data(self):
        data = bytes(range(37))
        for mode in STREAMS:
            with self.subTest(mode=mode):
                ciphertext = mode.encrypt(KEY, data, cipher=AES.AES128, iv=IV)
                self.assertEqual(len(ciphertext), len(data))
                context = mode.encryptor(KEY, cipher=AES.AES128, iv=IV)
                self.assertEqual(chunked(context, data, 5), ciphertext)
                self.assertEqual(
                    mode.decrypt(KEY, ciphertext, cipher=AES.AES128, iv=IV), data
                )

    def test_context_is_single_use(self):
        context = CBC.CBC.encryptor(KEY, cipher=AES.AES128, iv=IV)
        context.update(b"abc")
        context.finalize()
        with self.assertRaisesRegex(ValueError, "finalized"):
            context.update(b"abc")
        with self.assertRaisesRegex(ValueError, "finalized"):
            context.finalize()

    def test_failed_finalize_closes_context(self):
        context = CBC.CBC.decryptor(KEY, cipher=AES.AES128, iv=IV)
        context.update(bytes(16))
        with self.assertRaises(ValueError):
            context.finalize()
        with self.assertRaisesRegex(ValueError, "finalized"):
            context.finalize()

    def test_counter_seek_and_position(self):
        data = bytes(range(100))
        for mode in COUNTERS:
            with self.subTest(mode=mode):
                ciphertext = mode.encrypt(KEY, data, cipher=AES.AES128, iv=IV)
                context = mode.decryptor(KEY, cipher=AES.AES128, iv=IV)
                self.assertIsInstance(context, SeekableContext)
                self.assertEqual(context.position, 0)
                context.seek(37)
                self.assertEqual(context.position, 37)
                self.assertEqual(context.update(ciphertext[37:50]), data[37:50])
                self.assertEqual(context.position, 50)
                context.seek(3)
                self.assertEqual(context.update(ciphertext[3:]), data[3:])

    def test_belt_ctr_seek(self):
        key, iv = bytes(range(32)), bytes(16)
        ciphertext = BELT_CTR.BELT_CTR.encrypt(key, bytes(40), iv=iv)
        context = BELT_CTR.BELT_CTR.encryptor(key, iv=iv)
        context.seek(20)
        self.assertEqual(context.position, 20)
        self.assertEqual(context.update(bytes(20)), ciphertext[20:])

    def test_counter_seek_past_end(self):
        context = CTR.CTR32BE.encryptor(KEY, cipher=AES.AES128, iv=bytes(16))
        with self.assertRaises(ValueError):
            context.seek(16 << 32)
        with self.assertRaises(OverflowError):
            context.seek(-1)

    def test_counter_size_must_fit_block(self):
        self.assertEqual(
            len(CTR.CTR64BE.encrypt(bytes(8), b"abc", cipher=DES.DES, iv=bytes(8))), 3
        )
        with self.assertRaises(ValueError):
            CTR.CTR128BE.encrypt(bytes(8), b"abc", cipher=DES.DES, iv=bytes(8))


class ValidationTests(unittest.TestCase):
    def test_invalid_iv_and_key(self):
        for mode in PADDED + STREAMS + COUNTERS:
            with self.subTest(mode=mode):
                with self.assertRaises(ValueError):
                    mode.encrypt(KEY, bytes(16), cipher=AES.AES128, iv=bytes(15))
                with self.assertRaises(ValueError):
                    mode.encrypt(
                        bytes(15), bytes(16), cipher=AES.AES128, iv=iv_for(mode)
                    )
                with self.assertRaises(TypeError):
                    mode.encrypt(KEY, bytes(16), cipher="AES128", iv=iv_for(mode))
                with self.assertRaises(TypeError):
                    mode.encrypt(KEY, bytes(16), AES.AES128, iv_for(mode))
        with self.assertRaises(ValueError):
            BELT_CTR.BELT_CTR.encrypt(bytes(31), b"", iv=bytes(16))

    def test_xts(self):
        key = bytes(range(32))
        tweak = bytes(16)
        data = bytes(range(37))
        ciphertext = XTS.XTS.encrypt(key, data, cipher=AES.AES128, tweak=tweak)
        self.assertEqual(len(ciphertext), len(data))
        self.assertEqual(
            XTS.XTS.decrypt(key, ciphertext, cipher=AES.AES128, tweak=tweak), data
        )
        with self.assertRaisesRegex(ValueError, "distinct"):
            XTS.XTS.encrypt(bytes(32), data, cipher=AES.AES128, tweak=tweak)
        with self.assertRaises(ValueError):
            XTS.XTS.encrypt(key, bytes(15), cipher=AES.AES128, tweak=tweak)
        with self.assertRaises(ValueError):
            XTS.XTS.encrypt(key, data, cipher=AES.AES128, tweak=bytes(15))
        with self.assertRaises(ValueError):
            XTS.XTS.encrypt(bytes(range(16)), data, cipher=DES.DES, tweak=bytes(8))

    def test_cts(self):
        data = bytes(range(37))
        block = bytes(range(32))
        cbc = CBC.CBC.encrypt(
            KEY, block, cipher=AES.AES128, iv=IV, padding=Padding.NONE
        )
        # SP 800-38A addendum: CS1 and CS2 equal CBC on whole blocks; CS3 swaps the last two.
        for variant in (CTS.CBC_CS1, CTS.CBC_CS2):
            self.assertEqual(variant.encrypt(KEY, block, cipher=AES.AES128, iv=IV), cbc)
        self.assertEqual(
            CTS.CBC_CS3.encrypt(KEY, block, cipher=AES.AES128, iv=IV),
            cbc[16:] + cbc[:16],
        )
        for variant in (CTS.CBC_CS1, CTS.CBC_CS2, CTS.CBC_CS3):
            with self.subTest(variant=variant):
                ciphertext = variant.encrypt(KEY, data, cipher=AES.AES128, iv=IV)
                self.assertEqual(len(ciphertext), len(data))
                self.assertEqual(
                    variant.decrypt(KEY, ciphertext, cipher=AES.AES128, iv=IV), data
                )
                with self.assertRaises(ValueError):
                    variant.encrypt(KEY, data, cipher=AES.AES128)
        for variant in (CTS.ECB_CS1, CTS.ECB_CS2, CTS.ECB_CS3):
            with self.subTest(variant=variant):
                ciphertext = variant.encrypt(KEY, data, cipher=AES.AES128)
                self.assertEqual(
                    variant.decrypt(KEY, ciphertext, cipher=AES.AES128), data
                )
                with self.assertRaises(ValueError):
                    variant.encrypt(KEY, data, cipher=AES.AES128, iv=IV)
        with self.assertRaises(ValueError):
            CTS.CBC_CS3.encrypt(KEY, bytes(15), cipher=AES.AES128, iv=IV)
