from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class SPECK:
    SPECK32_64: ClassVar[SPECK]
    SPECK48_72: ClassVar[SPECK]
    SPECK48_96: ClassVar[SPECK]
    SPECK64_96: ClassVar[SPECK]
    SPECK64_128: ClassVar[SPECK]
    SPECK96_96: ClassVar[SPECK]
    SPECK96_144: ClassVar[SPECK]
    SPECK128_128: ClassVar[SPECK]
    SPECK128_192: ClassVar[SPECK]
    SPECK128_256: ClassVar[SPECK]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
