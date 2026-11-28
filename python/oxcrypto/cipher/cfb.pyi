from typing import ClassVar, final

from . import BlockCipherKey, CipherContext

@final
class CFB:
    CFB: ClassVar[CFB]

    def encrypt(
        self, key: BlockCipherKey, plaintext: bytes, /, *, iv: bytes
    ) -> bytes: ...
    def decrypt(
        self, key: BlockCipherKey, ciphertext: bytes, /, *, iv: bytes
    ) -> bytes: ...
    def encryptor(self, key: BlockCipherKey, /, *, iv: bytes) -> CipherContext: ...
    def decryptor(self, key: BlockCipherKey, /, *, iv: bytes) -> CipherContext: ...
