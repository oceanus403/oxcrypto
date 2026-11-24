from typing import ClassVar, final

@final
class RabbitCipher:
    @property
    def position(self) -> int: ...
    def apply_keystream(self, data: bytes, /) -> bytes: ...

@final
class RABBIT:
    RABBIT: ClassVar[RABBIT]
    RABBIT_KEY_ONLY: ClassVar[RABBIT]

    def apply_keystream(self, key: bytes, nonce: bytes, data: bytes, /) -> bytes: ...
    def new(self, key: bytes, nonce: bytes, /) -> RabbitCipher: ...
