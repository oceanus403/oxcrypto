from collections.abc import Buffer
from typing import ClassVar, Never, Self, final

from . import BlockCipherKey, CipherContext, Padding

@final
class PCBC:
    PCBC: ClassVar[PCBC]

    def __new__(cls, _: Never, /) -> Self: ...
    def encrypt(
        self,
        key: BlockCipherKey,
        plaintext: Buffer,
        /,
        *,
        iv: bytes,
        padding: Padding = ...,
    ) -> bytes: ...
    def decrypt(
        self,
        key: BlockCipherKey,
        ciphertext: Buffer,
        /,
        *,
        iv: bytes,
        padding: Padding = ...,
    ) -> bytes: ...
    def encryptor(
        self, key: BlockCipherKey, /, *, iv: bytes, padding: Padding = ...
    ) -> CipherContext: ...
    def decryptor(
        self, key: BlockCipherKey, /, *, iv: bytes, padding: Padding = ...
    ) -> CipherContext: ...
