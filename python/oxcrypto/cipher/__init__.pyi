from collections.abc import Buffer
from typing import ClassVar, Never, Self, final

@final
class BlockCipherKey:
    def __new__(cls, _: Never, /) -> Self: ...

@final
class Padding:
    PKCS7: ClassVar[Padding]
    ISO10126: ClassVar[Padding]
    ISO7816: ClassVar[Padding]
    ANSI_X923: ClassVar[Padding]
    NONE: ClassVar[Padding]

    def __new__(cls, _: Never, /) -> Self: ...

@final
class CipherContext:
    def __new__(cls, _: Never, /) -> Self: ...
    def update(self, data: Buffer, /) -> bytes: ...
    def finalize(self) -> bytes: ...

@final
class SeekableContext:
    def __new__(cls, _: Never, /) -> Self: ...
    def update(self, data: Buffer, /) -> bytes: ...
    def seek(self, offset: int, /) -> None: ...
    @property
    def position(self) -> int: ...
