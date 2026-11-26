from typing import ClassVar, final

from oxcrypto import SecretBytes
from oxcrypto.mac import MacKey

@final
class GHASH:
    GHASH: ClassVar[GHASH]

    def generate(self) -> MacKey: ...
    def from_bytes(self, key: bytes, /) -> MacKey: ...
    def from_secret(self, key: SecretBytes, /) -> MacKey: ...
