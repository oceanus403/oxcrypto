from typing import ClassVar, Never, Self, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class DES:
    DES: ClassVar[Self]
    TDES_EDE2: ClassVar[Self]
    TDES_EDE3: ClassVar[Self]
    TDES_EEE2: ClassVar[Self]
    TDES_EEE3: ClassVar[Self]

    def __new__(cls, _: Never, /) -> Self: ...
    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
