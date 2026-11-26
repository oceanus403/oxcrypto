from typing import ClassVar, final

from oxcrypto import SecretBytes

@final
class SalsaCipher:
    @property
    def position(self) -> int: ...
    def apply_keystream(self, data: bytes, /) -> bytes: ...
    def seek(self, offset: int, /) -> None: ...

@final
class SALSA:
    SALSA8: ClassVar[SALSA]
    SALSA12: ClassVar[SALSA]
    SALSA20: ClassVar[SALSA]
    XSALSA8: ClassVar[SALSA]
    XSALSA12: ClassVar[SALSA]
    XSALSA20: ClassVar[SALSA]

    def generate(self) -> SalsaKey: ...
    def from_bytes(self, key: bytes, /) -> SalsaKey: ...
    def from_secret(self, key: SecretBytes, /) -> SalsaKey: ...

@final
class SalsaKey:
    def apply_keystream(
        self, nonce: bytes, data: bytes, /, *, counter: int = 0
    ) -> bytes: ...
    def new(self, nonce: bytes, /, *, counter: int = 0) -> SalsaCipher: ...
