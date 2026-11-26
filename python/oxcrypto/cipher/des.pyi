from typing import ClassVar, final

from oxcrypto import SecretBytes

from . import BlockCipherKey

@final
class DES:
    DES: ClassVar[DES]
    TDES_EDE2: ClassVar[DES]
    TDES_EDE3: ClassVar[DES]
    TDES_EEE2: ClassVar[DES]
    TDES_EEE3: ClassVar[DES]

    @property
    def block_size(self) -> int: ...
    @property
    def key_size(self) -> int: ...
    def generate(self) -> BlockCipherKey: ...
    def from_bytes(self, key: bytes, /) -> BlockCipherKey: ...
    def from_secret(self, key: SecretBytes, /) -> BlockCipherKey: ...
