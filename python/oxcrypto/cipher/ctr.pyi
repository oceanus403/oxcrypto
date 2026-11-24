from typing import ClassVar, final

from . import BlockCipher, SeekableContext

@final
class CTR:
    CTR128BE: ClassVar[CTR]
    CTR128LE: ClassVar[CTR]
    CTR64BE: ClassVar[CTR]
    CTR64LE: ClassVar[CTR]
    CTR32BE: ClassVar[CTR]
    CTR32LE: ClassVar[CTR]

    def encrypt(
        self, key: bytes, data: bytes, /, *, cipher: BlockCipher, iv: bytes
    ) -> bytes: ...
    def decrypt(
        self, key: bytes, data: bytes, /, *, cipher: BlockCipher, iv: bytes
    ) -> bytes: ...
    def encryptor(
        self, key: bytes, /, *, cipher: BlockCipher, iv: bytes
    ) -> SeekableContext: ...
    def decryptor(
        self, key: bytes, /, *, cipher: BlockCipher, iv: bytes
    ) -> SeekableContext: ...
