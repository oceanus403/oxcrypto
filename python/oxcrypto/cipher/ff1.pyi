from collections.abc import Sequence
from typing import ClassVar, final

@final
class FF1:
    AES128: ClassVar[FF1]
    AES192: ClassVar[FF1]
    AES256: ClassVar[FF1]

    def encrypt(
        self, key: bytes, numerals: Sequence[int], /, *, radix: int, tweak: bytes = b""
    ) -> list[int]: ...
    def decrypt(
        self, key: bytes, numerals: Sequence[int], /, *, radix: int, tweak: bytes = b""
    ) -> list[int]: ...
