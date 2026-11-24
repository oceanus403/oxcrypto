from typing import ClassVar, final

@final
class Hc256Cipher:
    @property
    def position(self) -> int: ...
    def apply_keystream(self, data: bytes, /) -> bytes: ...

@final
class HC256:
    HC256: ClassVar[HC256]

    def apply_keystream(self, key: bytes, nonce: bytes, data: bytes, /) -> bytes: ...
    def new(self, key: bytes, nonce: bytes, /) -> Hc256Cipher: ...
