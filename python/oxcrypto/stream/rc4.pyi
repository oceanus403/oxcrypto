from typing import ClassVar, final

@final
class Rc4Cipher:
    @property
    def position(self) -> int: ...
    def apply_keystream(self, data: bytes, /) -> bytes: ...

@final
class RC4:
    RC4: ClassVar[RC4]

    def apply_keystream(self, key: bytes, nonce: bytes, data: bytes, /) -> bytes: ...
    def new(self, key: bytes, nonce: bytes, /) -> Rc4Cipher: ...
