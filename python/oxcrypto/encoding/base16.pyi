from typing import ClassVar, Never, Self, final

@final
class BASE16:
    LOWER: ClassVar[BASE16]
    UPPER: ClassVar[BASE16]
    MIXED: ClassVar[BASE16]

    def __new__(cls, _: Never, /) -> Self: ...
    def encode(self, data: bytes, /) -> bytes: ...
    def decode(self, data: bytes, /) -> bytes: ...
