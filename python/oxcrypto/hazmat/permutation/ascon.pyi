from typing import ClassVar, Never, Self, final

@final
class ASCON:
    ASCON: ClassVar[ASCON]

    def __new__(cls, _: Never, /) -> Self: ...
    def permute(self, state: bytes, /, *, rounds: int | None = None) -> bytes: ...
