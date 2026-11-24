from typing import ClassVar, final

@final
class AES_KW:
    KW_AES128: ClassVar[AES_KW]
    KW_AES192: ClassVar[AES_KW]
    KW_AES256: ClassVar[AES_KW]
    KWP_AES128: ClassVar[AES_KW]
    KWP_AES192: ClassVar[AES_KW]
    KWP_AES256: ClassVar[AES_KW]

    def wrap(self, kek: bytes, key: bytes, /) -> bytes: ...
    def unwrap(self, kek: bytes, wrapped: bytes, /) -> bytes: ...
