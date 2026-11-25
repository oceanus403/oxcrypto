from typing import ClassVar, final

@final
class XMSS:
    XMSSMT_SHA2_20_2_192: ClassVar[XMSS]
    XMSSMT_SHA2_20_4_192: ClassVar[XMSS]
    XMSSMT_SHA2_60_3_192: ClassVar[XMSS]
    XMSSMT_SHA2_60_6_192: ClassVar[XMSS]
    XMSSMT_SHA2_60_12_192: ClassVar[XMSS]
    XMSSMT_SHAKE_20_2_512: ClassVar[XMSS]
    XMSSMT_SHAKE_20_4_512: ClassVar[XMSS]
    XMSSMT_SHAKE_60_3_256: ClassVar[XMSS]
    XMSSMT_SHAKE_60_3_512: ClassVar[XMSS]
    XMSSMT_SHAKE_60_6_256: ClassVar[XMSS]
    XMSSMT_SHAKE_60_6_512: ClassVar[XMSS]
    XMSSMT_SHAKE_60_12_256: ClassVar[XMSS]
    XMSSMT_SHAKE_60_12_512: ClassVar[XMSS]
    XMSSMT_SHAKE256_20_2_192: ClassVar[XMSS]
    XMSSMT_SHAKE256_20_2_256: ClassVar[XMSS]
    XMSSMT_SHAKE256_20_4_192: ClassVar[XMSS]
    XMSSMT_SHAKE256_20_4_256: ClassVar[XMSS]
    XMSSMT_SHAKE256_60_3_192: ClassVar[XMSS]
    XMSSMT_SHAKE256_60_3_256: ClassVar[XMSS]
    XMSSMT_SHAKE256_60_6_192: ClassVar[XMSS]
    XMSSMT_SHAKE256_60_6_256: ClassVar[XMSS]
    XMSSMT_SHAKE256_60_12_192: ClassVar[XMSS]
    XMSSMT_SHAKE256_60_12_256: ClassVar[XMSS]
    XMSS_SHA2_10_192: ClassVar[XMSS]
    XMSS_SHA2_10_256: ClassVar[XMSS]
    XMSS_SHA2_10_512: ClassVar[XMSS]
    XMSS_SHA2_16_192: ClassVar[XMSS]
    XMSS_SHA2_16_256: ClassVar[XMSS]
    XMSS_SHA2_16_512: ClassVar[XMSS]
    XMSS_SHA2_20_192: ClassVar[XMSS]
    XMSS_SHA2_20_256: ClassVar[XMSS]
    XMSS_SHA2_20_512: ClassVar[XMSS]
    XMSS_SHAKE_10_256: ClassVar[XMSS]
    XMSS_SHAKE_10_512: ClassVar[XMSS]
    XMSS_SHAKE_16_256: ClassVar[XMSS]
    XMSS_SHAKE_16_512: ClassVar[XMSS]
    XMSS_SHAKE_20_256: ClassVar[XMSS]
    XMSS_SHAKE_20_512: ClassVar[XMSS]
    XMSS_SHAKE256_10_192: ClassVar[XMSS]
    XMSS_SHAKE256_10_256: ClassVar[XMSS]
    XMSS_SHAKE256_16_192: ClassVar[XMSS]
    XMSS_SHAKE256_16_256: ClassVar[XMSS]
    XMSS_SHAKE256_20_192: ClassVar[XMSS]
    XMSS_SHAKE256_20_256: ClassVar[XMSS]

    def generate(self) -> XMSSPrivateKey: ...
    def load_private_bytes(self, data: bytes, /) -> XMSSPrivateKey: ...
    def load_private_key(self, data: bytes, /) -> XMSSPrivateKey: ...
    def load_public_bytes(self, data: bytes, /) -> XMSSPublicKey: ...
    def load_public_key(self, data: bytes, /) -> XMSSPublicKey: ...

@final
class XMSSPrivateKey:
    @property
    def algorithm(self) -> XMSS: ...
    @property
    def remaining(self) -> int: ...
    def public_key(self) -> XMSSPublicKey: ...
    def sign(self, message: bytes, /) -> bytes: ...
    def to_bytes(self) -> bytes: ...

@final
class XMSSPublicKey:
    @property
    def algorithm(self) -> XMSS: ...
    def verify(self, signature: bytes, message: bytes, /) -> bool: ...
    def to_bytes(self) -> bytes: ...
