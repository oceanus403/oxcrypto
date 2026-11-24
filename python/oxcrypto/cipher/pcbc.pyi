from typing import ClassVar, final

from . import BlockCipher, CipherContext, Padding

@final
class PCBC:
    PCBC: ClassVar[PCBC]

    def encrypt(
        self,
        key: bytes,
        data: bytes,
        /,
        *,
        cipher: BlockCipher,
        iv: bytes,
        padding: Padding = ...,
    ) -> bytes: ...
    def decrypt(
        self,
        key: bytes,
        data: bytes,
        /,
        *,
        cipher: BlockCipher,
        iv: bytes,
        padding: Padding = ...,
    ) -> bytes: ...
    def encryptor(
        self, key: bytes, /, *, cipher: BlockCipher, iv: bytes, padding: Padding = ...
    ) -> CipherContext: ...
    def decryptor(
        self, key: bytes, /, *, cipher: BlockCipher, iv: bytes, padding: Padding = ...
    ) -> CipherContext: ...
