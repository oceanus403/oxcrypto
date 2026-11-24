from typing import ClassVar, final

@final
class ASCON:
    ASCON: ClassVar[ASCON]

    def permute(self, state: bytes, /, *, rounds: int | None = None) -> bytes: ...
