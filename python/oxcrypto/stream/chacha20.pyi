from typing import ClassVar, final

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

    def apply_keystream(
        self, key: bytes, nonce: bytes, data: bytes, /, *, counter: int = 0
    ) -> bytes: ...
    def new(self, key: bytes, nonce: bytes, /, *, counter: int = 0) -> ChaChaCipher: ...
