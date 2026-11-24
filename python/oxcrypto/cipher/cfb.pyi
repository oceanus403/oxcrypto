from typing import ClassVar, final

from . import BlockCipher, CipherContext

@final
class CFB:
    CFB: ClassVar[CFB]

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
