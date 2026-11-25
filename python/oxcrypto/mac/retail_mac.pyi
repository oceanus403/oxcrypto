from typing import ClassVar, final

from oxcrypto.mac import MacState

@final
class RETAIL_MAC:
    AES128: ClassVar[RETAIL_MAC]
    AES192: ClassVar[RETAIL_MAC]
    AES256: ClassVar[RETAIL_MAC]
    ARIA128: ClassVar[RETAIL_MAC]
    ARIA192: ClassVar[RETAIL_MAC]
    ARIA256: ClassVar[RETAIL_MAC]
    BELT_BLOCK: ClassVar[RETAIL_MAC]
    BLOWFISH: ClassVar[RETAIL_MAC]
    BLOWFISH_LE: ClassVar[RETAIL_MAC]
    CAMELLIA128: ClassVar[RETAIL_MAC]
    CAMELLIA192: ClassVar[RETAIL_MAC]
    CAMELLIA256: ClassVar[RETAIL_MAC]
    CAST5: ClassVar[RETAIL_MAC]
    CAST6: ClassVar[RETAIL_MAC]
    DES: ClassVar[RETAIL_MAC]
    GIFT128: ClassVar[RETAIL_MAC]
    GOST89_CRYPTO_PRO_A: ClassVar[RETAIL_MAC]
    GOST89_CRYPTO_PRO_B: ClassVar[RETAIL_MAC]
    GOST89_CRYPTO_PRO_C: ClassVar[RETAIL_MAC]
    GOST89_CRYPTO_PRO_D: ClassVar[RETAIL_MAC]
    GOST89_TEST: ClassVar[RETAIL_MAC]
    IDEA: ClassVar[RETAIL_MAC]
    KUZNYECHIK: ClassVar[RETAIL_MAC]
    MAGMA: ClassVar[RETAIL_MAC]
    RC2: ClassVar[RETAIL_MAC]
    RC5_32_12_16: ClassVar[RETAIL_MAC]
    SERPENT: ClassVar[RETAIL_MAC]
    SM4: ClassVar[RETAIL_MAC]
    SPECK128_128: ClassVar[RETAIL_MAC]
    SPECK128_192: ClassVar[RETAIL_MAC]
    SPECK128_256: ClassVar[RETAIL_MAC]
    SPECK64_128: ClassVar[RETAIL_MAC]
    SPECK64_96: ClassVar[RETAIL_MAC]
    SPECK96_144: ClassVar[RETAIL_MAC]
    SPECK96_96: ClassVar[RETAIL_MAC]
    TDES_EDE2: ClassVar[RETAIL_MAC]
    TDES_EDE3: ClassVar[RETAIL_MAC]
    TDES_EEE2: ClassVar[RETAIL_MAC]
    TDES_EEE3: ClassVar[RETAIL_MAC]
    THREEFISH1024: ClassVar[RETAIL_MAC]
    THREEFISH256: ClassVar[RETAIL_MAC]
    THREEFISH512: ClassVar[RETAIL_MAC]
    TWOFISH: ClassVar[RETAIL_MAC]

    def mac(self, key: bytes, data: bytes, /) -> bytes: ...
    def verify_or_raise(self, key: bytes, data: bytes, tag: bytes, /) -> None: ...
    def verify(self, key: bytes, data: bytes, tag: bytes, /) -> bool: ...
    def new(self, key: bytes, /) -> MacState: ...
    def generate_key(self) -> bytes: ...
