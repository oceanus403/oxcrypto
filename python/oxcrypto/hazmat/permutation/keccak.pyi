from typing import ClassVar, Never, Self, final

@final
class KECCAK:
    KECCAK_F200: ClassVar[KECCAK]
    KECCAK_F400: ClassVar[KECCAK]
    KECCAK_F800: ClassVar[KECCAK]
    KECCAK_F1600: ClassVar[KECCAK]

    def __new__(cls, _: Never, /) -> Self: ...
    def permute(self, state: bytes, /, *, rounds: int | None = None) -> bytes: ...
