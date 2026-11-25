from typing import ClassVar, final

from oxcrypto.mac import MacState

@final
class CBC_MAC:
    AES128: ClassVar[CBC_MAC]
    AES192: ClassVar[CBC_MAC]
    AES256: ClassVar[CBC_MAC]
    ARIA128: ClassVar[CBC_MAC]
    ARIA192: ClassVar[CBC_MAC]
    ARIA256: ClassVar[CBC_MAC]
    BELT_BLOCK: ClassVar[CBC_MAC]
    BLOWFISH: ClassVar[CBC_MAC]
    BLOWFISH_LE: ClassVar[CBC_MAC]
    CAMELLIA128: ClassVar[CBC_MAC]
    CAMELLIA192: ClassVar[CBC_MAC]
    CAMELLIA256: ClassVar[CBC_MAC]
    CAST5: ClassVar[CBC_MAC]
    CAST6: ClassVar[CBC_MAC]
    DES: ClassVar[CBC_MAC]
    GIFT128: ClassVar[CBC_MAC]
    GOST89_CRYPTO_PRO_A: ClassVar[CBC_MAC]
    GOST89_CRYPTO_PRO_B: ClassVar[CBC_MAC]
    GOST89_CRYPTO_PRO_C: ClassVar[CBC_MAC]
    GOST89_CRYPTO_PRO_D: ClassVar[CBC_MAC]
    GOST89_TEST: ClassVar[CBC_MAC]
    IDEA: ClassVar[CBC_MAC]
    KUZNYECHIK: ClassVar[CBC_MAC]
    MAGMA: ClassVar[CBC_MAC]
    RC2: ClassVar[CBC_MAC]
    RC5_32_12_16: ClassVar[CBC_MAC]
    SERPENT: ClassVar[CBC_MAC]
    SM4: ClassVar[CBC_MAC]
    SPECK128_128: ClassVar[CBC_MAC]
    SPECK128_192: ClassVar[CBC_MAC]
    SPECK128_256: ClassVar[CBC_MAC]
    SPECK64_128: ClassVar[CBC_MAC]
    SPECK64_96: ClassVar[CBC_MAC]
    SPECK96_144: ClassVar[CBC_MAC]
    SPECK96_96: ClassVar[CBC_MAC]
    TDES_EDE2: ClassVar[CBC_MAC]
    TDES_EDE3: ClassVar[CBC_MAC]
    TDES_EEE2: ClassVar[CBC_MAC]
    TDES_EEE3: ClassVar[CBC_MAC]
    THREEFISH1024: ClassVar[CBC_MAC]
    THREEFISH256: ClassVar[CBC_MAC]
    THREEFISH512: ClassVar[CBC_MAC]
    TWOFISH: ClassVar[CBC_MAC]

    def mac(self, key: bytes, data: bytes, /) -> bytes: ...
    def verify_or_raise(self, key: bytes, data: bytes, tag: bytes, /) -> None: ...
    def verify(self, key: bytes, data: bytes, tag: bytes, /) -> bool: ...
    def new(self, key: bytes, /) -> MacState: ...
    def generate_key(self) -> bytes: ...
