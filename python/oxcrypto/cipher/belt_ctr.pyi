from collections.abc import Buffer
from typing import ClassVar, Never, Self, final

from . import BlockCipherKey, SeekableContext

@final
class BELT_CTR:
    BELT_CTR: ClassVar[BELT_CTR]

    def __new__(cls, _: Never, /) -> Self: ...
    def encrypt(
        self, key: BlockCipherKey, plaintext: Buffer, /, *, iv: bytes
    ) -> bytes: ...
    def decrypt(
        self, key: BlockCipherKey, ciphertext: Buffer, /, *, iv: bytes
    ) -> bytes: ...
    def encryptor(self, key: BlockCipherKey, /, *, iv: bytes) -> SeekableContext: ...
    def decryptor(self, key: BlockCipherKey, /, *, iv: bytes) -> SeekableContext: ...
