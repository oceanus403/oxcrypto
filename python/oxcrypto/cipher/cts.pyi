from typing import ClassVar, final

from . import BlockCipher

@final
class CTS:
    CBC_CS1: ClassVar[CTS]
    CBC_CS2: ClassVar[CTS]
    CBC_CS3: ClassVar[CTS]
    ECB_CS1: ClassVar[CTS]
    ECB_CS2: ClassVar[CTS]
    ECB_CS3: ClassVar[CTS]

    def encrypt(
        self,
        key: bytes,
        data: bytes,
        /,
        *,
        cipher: BlockCipher,
        iv: bytes | None = None,
    ) -> bytes: ...
    def decrypt(
        self,
        key: bytes,
        data: bytes,
        /,
        *,
        cipher: BlockCipher,
        iv: bytes | None = None,
    ) -> bytes: ...
