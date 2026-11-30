from collections.abc import Buffer
from typing import ClassVar, Never, Self, final, override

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

    def __new__(cls, _: Never, /) -> Self: ...
    def generate(self) -> XMSSPrivateKey: ...
    def load_private_bytes(self, data: bytes, /) -> XMSSPrivateKey: ...
    def load_public_bytes(self, data: bytes, /) -> XMSSPublicKey: ...

@final
class XMSSPrivateKey:
    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def algorithm(self) -> XMSS: ...
    @property
    def remaining(self) -> int: ...
    def public_key(self) -> XMSSPublicKey: ...
    def sign(self, message: Buffer, /) -> bytes: ...
    def to_bytes(self) -> bytes: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    __hash__: ClassVar[None]  # type: ignore[assignment]

@final
class XMSSPublicKey:
    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def algorithm(self) -> XMSS: ...
    def verify(self, signature: bytes, message: Buffer, /) -> bool: ...
    def to_bytes(self) -> bytes: ...
    @override
    def __eq__(self, other: object, /) -> bool: ...
    @override
    def __hash__(self) -> int: ...
