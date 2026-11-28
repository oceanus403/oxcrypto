from typing import ClassVar, final

from . import BlockCipherKey, SeekableContext

@final
class BELT_CTR:
    BELT_CTR: ClassVar[BELT_CTR]

    def encrypt(
        self, key: BlockCipherKey, plaintext: bytes, /, *, iv: bytes
    ) -> bytes: ...
    def decrypt(
        self, key: BlockCipherKey, ciphertext: bytes, /, *, iv: bytes
    ) -> bytes: ...
    def encryptor(self, key: BlockCipherKey, /, *, iv: bytes) -> SeekableContext: ...
    def decryptor(self, key: BlockCipherKey, /, *, iv: bytes) -> SeekableContext: ...
