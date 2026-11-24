from typing import ClassVar, final

@final
class KECCAK:
    KECCAK_F200: ClassVar[KECCAK]
    KECCAK_F400: ClassVar[KECCAK]
    KECCAK_F800: ClassVar[KECCAK]
    KECCAK_F1600: ClassVar[KECCAK]

    def permute(self, state: bytes, /, *, rounds: int | None = None) -> bytes: ...
