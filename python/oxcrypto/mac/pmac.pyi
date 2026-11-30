from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes
from oxcrypto.mac import MACKey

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

    def __new__(cls, _: Never, /) -> Self: ...
    def generate(self) -> MACKey: ...
    def from_bytes(self, key: bytes, /) -> MACKey: ...
    def from_secret(self, key: SecretBytes, /) -> MACKey: ...
