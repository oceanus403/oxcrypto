from typing import ClassVar, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class ARIA:
    ARIA128: ClassVar[ARIA]
    ARIA192: ClassVar[ARIA]
    ARIA256: ClassVar[ARIA]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
