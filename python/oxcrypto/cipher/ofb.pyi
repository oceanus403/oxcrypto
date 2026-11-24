from typing import ClassVar, final

from . import BlockCipher, CipherContext

@final
class OFB:
    OFB: ClassVar[OFB]

    def encrypt(
        self, key: bytes, data: bytes, /, *, cipher: BlockCipher, iv: bytes
    ) -> bytes: ...
    def decrypt(
        self, key: bytes, data: bytes, /, *, cipher: BlockCipher, iv: bytes
    ) -> bytes: ...
    def encryptor(
        self, key: bytes, /, *, cipher: BlockCipher, iv: bytes
    ) -> CipherContext: ...
    def decryptor(
        self, key: bytes, /, *, cipher: BlockCipher, iv: bytes
    ) -> CipherContext: ...
