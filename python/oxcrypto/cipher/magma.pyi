from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class MAGMA:
    MAGMA: ClassVar[Self]
    GOST89_CRYPTOPRO_A: ClassVar[Self]
    GOST89_CRYPTOPRO_B: ClassVar[Self]
    GOST89_CRYPTOPRO_C: ClassVar[Self]
    GOST89_CRYPTOPRO_D: ClassVar[Self]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
