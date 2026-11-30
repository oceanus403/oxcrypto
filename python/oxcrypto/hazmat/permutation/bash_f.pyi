from typing import ClassVar, Never, Self, final

@final
class BASH_F:
    BASH_F: ClassVar[BASH_F]

    def __new__(cls, _: Never, /) -> Self: ...
    def permute(self, state: bytes, /) -> bytes: ...
