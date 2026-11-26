from typing import ClassVar, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class MAGMA:
    MAGMA: ClassVar[MAGMA]
    GOST89_CRYPTOPRO_A: ClassVar[MAGMA]
    GOST89_CRYPTOPRO_B: ClassVar[MAGMA]
    GOST89_CRYPTOPRO_C: ClassVar[MAGMA]
    GOST89_CRYPTOPRO_D: ClassVar[MAGMA]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
