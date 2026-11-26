from typing import ClassVar, final

from oxcrypto import SecretBytes

@final
class ChaChaCipher:
    @property
    def position(self) -> int: ...
    def apply_keystream(self, data: bytes, /) -> bytes: ...
    def seek(self, offset: int, /) -> None: ...

@final
class CHACHA:
    CHACHA8: ClassVar[CHACHA]
    CHACHA12: ClassVar[CHACHA]
    CHACHA20: ClassVar[CHACHA]
    XCHACHA8: ClassVar[CHACHA]
    XCHACHA12: ClassVar[CHACHA]
    XCHACHA20: ClassVar[CHACHA]
    CHACHA20_LEGACY: ClassVar[CHACHA]

    def generate(self) -> ChaChaKey: ...
    def from_bytes(self, key: bytes, /) -> ChaChaKey: ...
    def from_secret(self, key: SecretBytes, /) -> ChaChaKey: ...

@final
class ChaChaKey:
    def apply_keystream(
        self, nonce: bytes, data: bytes, /, *, counter: int = 0
    ) -> bytes: ...
    def new(self, nonce: bytes, /, *, counter: int = 0) -> ChaChaCipher: ...
