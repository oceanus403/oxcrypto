from collections.abc import Buffer
from typing import ClassVar, Never, Self, final

from . import BlockCipherKey, CipherContext

@final
class CFB8:
    CFB8: ClassVar[CFB8]

    def __new__(cls, _: Never, /) -> Self: ...
    def encrypt(
        self, key: BlockCipherKey, plaintext: Buffer, /, *, iv: bytes
    ) -> bytes: ...
    def decrypt(
        self, key: BlockCipherKey, ciphertext: Buffer, /, *, iv: bytes
    ) -> bytes: ...
    def encryptor(self, key: BlockCipherKey, /, *, iv: bytes) -> CipherContext: ...
    def decryptor(self, key: BlockCipherKey, /, *, iv: bytes) -> CipherContext: ...
