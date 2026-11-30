from typing import ClassVar, Never, Self, final

@final
class BASE32:
    UPPER: ClassVar[BASE32]
    UPPER_UNPADDED: ClassVar[BASE32]
    LOWER: ClassVar[BASE32]
    LOWER_UNPADDED: ClassVar[BASE32]

    def __new__(cls, _: Never, /) -> Self: ...
    def encode(self, data: bytes, /) -> bytes: ...
    def decode(self, data: bytes, /) -> bytes: ...
