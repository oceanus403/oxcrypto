from typing import ClassVar, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class AES:
    AES128: ClassVar[AES]
    AES192: ClassVar[AES]
    AES256: ClassVar[AES]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
