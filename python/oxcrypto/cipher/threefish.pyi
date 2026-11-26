from typing import ClassVar, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class THREEFISH:
    THREEFISH256: ClassVar[THREEFISH]
    THREEFISH512: ClassVar[THREEFISH]
    THREEFISH1024: ClassVar[THREEFISH]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
