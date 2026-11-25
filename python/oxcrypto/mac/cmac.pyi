from typing import ClassVar, final

from oxcrypto.mac import MacState

@final
class CMAC:
    AES128: ClassVar[CMAC]
    AES192: ClassVar[CMAC]
    AES256: ClassVar[CMAC]
    ARIA128: ClassVar[CMAC]
    ARIA192: ClassVar[CMAC]
    ARIA256: ClassVar[CMAC]
    BELT_BLOCK: ClassVar[CMAC]
    BLOWFISH: ClassVar[CMAC]
    BLOWFISH_LE: ClassVar[CMAC]
    CAMELLIA128: ClassVar[CMAC]
    CAMELLIA192: ClassVar[CMAC]
    CAMELLIA256: ClassVar[CMAC]
    CAST5: ClassVar[CMAC]
    CAST6: ClassVar[CMAC]
    DES: ClassVar[CMAC]
    GIFT128: ClassVar[CMAC]
    GOST89_CRYPTO_PRO_A: ClassVar[CMAC]
    GOST89_CRYPTO_PRO_B: ClassVar[CMAC]
    GOST89_CRYPTO_PRO_C: ClassVar[CMAC]
    GOST89_CRYPTO_PRO_D: ClassVar[CMAC]
    GOST89_TEST: ClassVar[CMAC]
    IDEA: ClassVar[CMAC]
    KUZNYECHIK: ClassVar[CMAC]
    MAGMA: ClassVar[CMAC]
    RC2: ClassVar[CMAC]
    RC5_32_12_16: ClassVar[CMAC]
    SERPENT: ClassVar[CMAC]
    SM4: ClassVar[CMAC]
    SPECK128_128: ClassVar[CMAC]
    SPECK128_192: ClassVar[CMAC]
    SPECK128_256: ClassVar[CMAC]
    SPECK64_128: ClassVar[CMAC]
    SPECK64_96: ClassVar[CMAC]
    TDES_EDE2: ClassVar[CMAC]
    TDES_EDE3: ClassVar[CMAC]
    TDES_EEE2: ClassVar[CMAC]
    TDES_EEE3: ClassVar[CMAC]
    THREEFISH256: ClassVar[CMAC]
    TWOFISH: ClassVar[CMAC]

    def mac(self, key: bytes, data: bytes, /) -> bytes: ...
    def verify_or_raise(self, key: bytes, data: bytes, tag: bytes, /) -> None: ...
    def verify(self, key: bytes, data: bytes, tag: bytes, /) -> bool: ...
    def new(self, key: bytes, /) -> MacState: ...
    def generate_key(self) -> bytes: ...
