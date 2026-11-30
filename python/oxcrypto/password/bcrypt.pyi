from typing import ClassVar, Never, Self, final

@final
class BCRYPT:
    BCRYPT_2A: ClassVar[BCRYPT]
    BCRYPT_2B: ClassVar[BCRYPT]
    BCRYPT_2Y: ClassVar[BCRYPT]

    def __new__(cls, _: Never, /) -> Self: ...
    def hash(self, password: bytes, /, *, cost: int = 12) -> str: ...
    def verify(self, password: bytes, encoded: str, /) -> bool: ...
