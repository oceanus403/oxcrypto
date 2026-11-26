from typing import ClassVar, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class CAMELLIA:
    CAMELLIA128: ClassVar[CAMELLIA]
    CAMELLIA192: ClassVar[CAMELLIA]
    CAMELLIA256: ClassVar[CAMELLIA]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
