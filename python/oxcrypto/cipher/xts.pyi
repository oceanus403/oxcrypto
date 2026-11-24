from typing import ClassVar, final

from . import BlockCipher

@final
class XTS:
    XTS: ClassVar[XTS]

    def encrypt(
        self, key: bytes, data: bytes, /, *, cipher: BlockCipher, tweak: bytes
    ) -> bytes: ...
    def decrypt(
        self, key: bytes, data: bytes, /, *, cipher: BlockCipher, tweak: bytes
    ) -> bytes: ...
