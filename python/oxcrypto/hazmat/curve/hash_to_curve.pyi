from typing import ClassVar, final

@final
class HASH_TO_CURVE:
    P256_XMD_SHA256_SSWU: ClassVar[HASH_TO_CURVE]
    P384_XMD_SHA384_SSWU: ClassVar[HASH_TO_CURVE]
    P521_XMD_SHA512_SSWU: ClassVar[HASH_TO_CURVE]
    SECP256K1_XMD_SHA256_SSWU: ClassVar[HASH_TO_CURVE]

    def hash(self, msg: bytes, /, *, dst: bytes, compressed: bool = False) -> bytes: ...
    def encode(
        self, msg: bytes, /, *, dst: bytes, compressed: bool = False
    ) -> bytes: ...
