from typing import ClassVar, final

from oxcrypto import SecretBytes
from oxcrypto.mac import MacKey

@final
class POLY1305:
    POLY1305: ClassVar[POLY1305]

    def generate(self) -> MacKey: ...
    def from_bytes(self, key: bytes, /) -> MacKey: ...
    def from_secret(self, key: SecretBytes, /) -> MacKey: ...
