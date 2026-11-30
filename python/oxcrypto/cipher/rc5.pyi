from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class RC5:
    RC5_8_12_4: ClassVar[RC5]
    RC5_16_16_8: ClassVar[RC5]
    RC5_32_12_16: ClassVar[RC5]
    RC5_32_16_16: ClassVar[RC5]
    RC5_64_24_24: ClassVar[RC5]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
