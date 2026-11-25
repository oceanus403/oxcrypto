from typing import ClassVar, final

from oxcrypto.mac import MacState

@final
class PMAC:
    AES128: ClassVar[PMAC]
    AES192: ClassVar[PMAC]
    AES256: ClassVar[PMAC]
    ARIA128: ClassVar[PMAC]
    ARIA192: ClassVar[PMAC]
    ARIA256: ClassVar[PMAC]
    BELT_BLOCK: ClassVar[PMAC]
    BLOWFISH: ClassVar[PMAC]
    BLOWFISH_LE: ClassVar[PMAC]
    CAMELLIA128: ClassVar[PMAC]
    CAMELLIA192: ClassVar[PMAC]
    CAMELLIA256: ClassVar[PMAC]
    CAST5: ClassVar[PMAC]
    CAST6: ClassVar[PMAC]
    DES: ClassVar[PMAC]
    GIFT128: ClassVar[PMAC]
    GOST89_CRYPTO_PRO_A: ClassVar[PMAC]
    GOST89_CRYPTO_PRO_B: ClassVar[PMAC]
    GOST89_CRYPTO_PRO_C: ClassVar[PMAC]
    GOST89_CRYPTO_PRO_D: ClassVar[PMAC]
    GOST89_TEST: ClassVar[PMAC]
    IDEA: ClassVar[PMAC]
    KUZNYECHIK: ClassVar[PMAC]
    MAGMA: ClassVar[PMAC]
    RC2: ClassVar[PMAC]
    RC5_32_12_16: ClassVar[PMAC]
    SERPENT: ClassVar[PMAC]
    SM4: ClassVar[PMAC]
    SPECK128_128: ClassVar[PMAC]
    SPECK128_192: ClassVar[PMAC]
    SPECK128_256: ClassVar[PMAC]
    SPECK64_128: ClassVar[PMAC]
    SPECK64_96: ClassVar[PMAC]
    TDES_EDE2: ClassVar[PMAC]
    TDES_EDE3: ClassVar[PMAC]
    TDES_EEE2: ClassVar[PMAC]
    TDES_EEE3: ClassVar[PMAC]
    THREEFISH256: ClassVar[PMAC]
    TWOFISH: ClassVar[PMAC]

    def mac(self, key: bytes, data: bytes, /) -> bytes: ...
    def verify_or_raise(self, key: bytes, data: bytes, tag: bytes, /) -> None: ...
    def verify(self, key: bytes, data: bytes, tag: bytes, /) -> bool: ...
    def new(self, key: bytes, /) -> MacState: ...
    def generate_key(self) -> bytes: ...
