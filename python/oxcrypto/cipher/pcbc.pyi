from typing import ClassVar, final

from . import BlockCipherKey, CipherContext, Padding

@final
class PCBC:
    PCBC: ClassVar[PCBC]

    def encrypt(
        self,
        key: BlockCipherKey,
        plaintext: bytes,
        /,
        *,
        iv: bytes,
        padding: Padding = ...,
    ) -> bytes: ...
    def decrypt(
        self,
        key: BlockCipherKey,
        ciphertext: bytes,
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
