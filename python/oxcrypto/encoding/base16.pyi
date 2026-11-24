from typing import ClassVar, final

@final
class BASE16:
    LOWER: ClassVar[BASE16]
    UPPER: ClassVar[BASE16]
    MIXED: ClassVar[BASE16]

    def encode(self, data: bytes, /) -> bytes: ...
    def decode(self, data: bytes, /) -> bytes: ...
