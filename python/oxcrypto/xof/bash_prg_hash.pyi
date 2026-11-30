from collections.abc import Buffer, Iterable
from typing import ClassVar, Never, Self, final

from . import XOFHasher

@final
class BASH_PRG_HASH:
    BASH_PRG128_1: ClassVar[BASH_PRG_HASH]
    BASH_PRG128_2: ClassVar[BASH_PRG_HASH]
    BASH_PRG192_1: ClassVar[BASH_PRG_HASH]
    BASH_PRG192_2: ClassVar[BASH_PRG_HASH]
    BASH_PRG256_1: ClassVar[BASH_PRG_HASH]
    BASH_PRG256_2: ClassVar[BASH_PRG_HASH]

    def __new__(cls, _: Never, /) -> Self: ...
    def digest(self, data: Buffer, length: int, /, *, header: bytes = b"") -> bytes: ...
    def digest_chunks(
        self, chunks: Iterable[Buffer], length: int, /, *, header: bytes = b""
    ) -> bytes: ...
    def new(self, *, header: bytes = b"") -> XOFHasher: ...
